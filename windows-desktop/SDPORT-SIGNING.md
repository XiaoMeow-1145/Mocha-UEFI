# Mocha SDMMC3 · Windows 10 Enterprise 15035 ARM32 签名与安装

**板级 v2 驱动已在启用官方测试签名的 ARM32 15035 WinPE 中加载。目标 Windows Client 默认策略接受的签名回件仍待取得。** 独立的 SDHCI 模型向 Windows 提供 `ACPI\MOCH0003`。在这个设备上，Windows 选择了板级 INF，内核中出现一份 `mochasd3.sys`，随后启动了卡存储设备和磁盘。板上加载及独立 microSD 的持久读写还需真机验证。[模型上的驱动和设备树](<sdmmc3-driver/README.md#L227>) · [平板测试镜像与操作](<sdmmc3-driver/README.md#L208>)

项目固件归档中的 `SecureBoot=0`、`SetupMode=1` 和部署 BCD 中的预览签名设置已有回读记录。工作区的微软 Inf2Cat 拒绝 RS2 ARM32 目标。已检查的微软介质和公开目录中尚未找到适用的板级包。在原版 ARM32 WinPE 中，微软 SD 目录接受自己的 INF、SYS，未签名 v2 包的两个目录成员均报 `TRUST_E_NOSIGNATURE`。同版 PE 在开发证书有效期内识别开发包的签名和成员，使用原证书库时返回 `CERT_E_UNTRUSTEDROOT`。早期无板级设备的 SCM 对照在原版配置下返回 `577`，测试签名配置下返回 `1058`。[七组成员验签](<../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/native-catalog-members-15035.json#L277-L355>) · [开发包及来宾验签](<sdmmc3-driver/README.md#L181>) · [SCM 对照](<sdmmc3-driver/README.md#L189>) · [只读复核程序](<audit_sdport_signing.py>)

## 固件、引导链与原版内核

| 检查对象 | 从归档得到的结果 |
|---|---|
| 项目 UEFI | `sd-windows` SHA-256 `ecc9dc4c8ef6af751612bf0568542bde62b19e2fe4b9447a96460b76aaca9f09`。链接映像中 `efi_init_secure_state` 位于 `0x80a679f4`，调用 `efi_set_variable_int` 时分别向 `SecureBoot` 写 0、向 `SetupMode` 写 1。该例程的字节与最终镜像相符。也核对了已有实机 RAM 启动记录所指的 `slot-write` 镜像 `476682f3d51286b4d4c5433df931fabb408f232e1cabae3d706b71841617e8cf`，其文件偏移 `0x685c0` 的同一初始化逻辑给出相同值。结论限于这两个构建的固件行为。[基础镜像](../build/mocha15035-storage/firmware.json#L12) · [诊断镜像归档](../build/mocha15035-storage/slot-write/physical-ramboot-20261125T060635.361090Z.json#L5) · [工程配置](../build/mocha/.config#L350) · [UEFI 状态初始化](../build/u-boot-src/lib/efi_loader/efi_var_common.c#L305) |
| 当前部署 BCD | 读取既有磁盘文件第一分区中的 BCD。SHA-256 `6ed84ca1f3094d0d649c8466093845ecd14c520cb8a62830d8541e3a78fd97cc` 与已有实卡回读记录一致。默认对象 `{faa26d7f-9bd0-5a28-aea9-3dee0d76aa74}`，路径 `\Windows\System32\winload.efi`。10 个对象（含继承设置）均没有库级 `LoadOptionsString`、`DisableIntegrityChecks`、`AllowPrereleaseSignatures` 或加载器级 `AllowPrereleaseSignatures`。同时核实了 Insider 的 `Library.AllowFlightSignatures`（`0x1600007e`）。部署盘的 `{bootmgr}` 和一个非活动模板均存 `01`，活动加载器没有显式设置该项。原版 Setup PE 的 8 个对象中，仅 `{bootmgr}` 存 `01`。这两份 BCD 记录的是各自介质的原始启动配置。[部署生成逻辑](deploy_bcd.py#L35) · [回读](../build/win15035-qemu/card-62534975488/physical-f46ncw2a/readback.json#L30) · [微软 BCD Library 元素](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bcd/bcdlibraryelementtypes) · [OSLoader 元素](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bcd/bcdosloaderelementtypes)  · [逐对象复核](<../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/original-trust-chain-15035.json>) |
| 目标版本与文件身份 | WIM 索引 1 为 `Windows 10 Enterprise VL Insider Preview`、Client、`10.0.15035.0`、WIM 架构值 5。部署回读中，Boot Manager SHA-256 为 `38d4fe1e8b1824eeaee35a70fd993cefbdf1cb05ee6601a0534694544d5ac242`，Winload 为 `0fc4f922df4c3ce979ae371ad12fafd5094b67ff89a6ed1fe5dcb251bc8e82af`，NT 为 `4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1`。后续验证可直接对照这些值。[原始介质](../.deps/windows-media/15035-arm32/verification.json#L59) · [原版文件回读](../build/win15035-qemu/card-62534975488/physical-f46ncw2a/readback.json#L43) |

微软把固件 Secure Boot 关闭列为历史上允许**有效交叉签名**的条件之一。微软其后废止了内核驱动交叉签名证书计划，公开说明明确指出现已不能用已过期的交叉证书生成新驱动签名。项目固件的变量值并未给项目签发者建立 Windows 内核信任。当前 15035 的微软开发构建标签和原版文件所带的微软签名，同样不能授权另一个发布者。[Windows 内核签名政策及例外](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) · [历史证书计划的终止](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/deprecation-of-software-publisher-certificates-and-commercial-release-certificates)

## 已有驱动与签名工具

- **15035 收件箱。** 安装 WIM SHA-256 为 `527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178`。707 个 SYS 路径按完整文件 SHA-256 去重后是 314 个，全部为 `IMAGE_FILE_MACHINE_ARMNT`（`0x01c4`）。普通导入及延迟导入均未发现 `sdport.sys` 或 `SdPortInitialize` 的消费者。324 个 DriverStore INF 中，`c_sdhost.inf` 只提供设备类安装，`sdbus.inf` 将 `PNP0D40`、`NVDA0112`、`NVDA0212` 分别匹配到 `SDHost`、`SDHostNVidia`、`SDHostNVidiaT40`，全部使用 `sdbus` 服务。原版 SDPORT 提供端口接口，SDSTOR 是卡存储功能驱动。未识别出适配板级未接 WP 的收件箱 host miniport 或相应的受支持 INF 配置。[复核程序](audit_sdport_signing.py#L28) · [原版 INF 与服务归档](../build/qemu-winre80.lWcTJjJ6/15035-storage.json#L198)
- **二进制身份。** 原版 `sdbus.sys`、`sdport.sys`、`sdstor.sys` 的嵌入签名中，SHA-256 摘要与文件内容相符，签署者是 `Microsoft Windows`，签发者是 `Microsoft Development PCA 2014`，未列时间戳。Linux 默认信任库验证报 `unable to get local issuer certificate`，因此这里证明的是文件身份、摘要和所声明的签发者。Windows 对新包的内核策略验证应单独记录。[端口驱动与源码接口证据](../build/mocha15035-storage/wp-native-candidate/sdport-audit/verification.json#L85)
- **补充搜索范围。** 15035 安装 PE 的两个索引各 178 个 DriverStore INF，WinRE 有 179 个，SDHost 仍只有设备类和 `sdbus`。归档的 Surface RT 8.0 中文恢复介质 347 个 DriverStore INF 中有类安装器及六代 `sdbus.inf`，未识别出匹配本板的独立包。微软更新目录用 `Tegra124`、`NVIDIA Tegra`、`Tegra SD Host Controller`、`NVIDIA SD`、`NVDA0212`、`MOCH0003`、`SD Host Controller ARM` 均无命中。宽查询 `SD Host Controller` 有结果。微软标准 SDHC 示例发布的是源码，本项目已有的示例编译结果为本地未签 ARMNT PE。公开搜索结果无法确定微软或 OEM 私有目录中有无带授权的 BSP。[微软更新目录查询](https://www.catalog.update.microsoft.com/Search.aspx?q=Tegra%20SD%20Host%20Controller) · [宽查询](https://www.catalog.update.microsoft.com/Search.aspx?q=SD%20Host%20Controller) · [微软 SDHC 示例](https://learn.microsoft.com/en-us/samples/microsoft/windows-driver-samples/standard-sd-host-controller-miniport/) · [本地示例构建](../build/mocha15035-storage/wp-native-candidate/sdport-audit/verification.json#L88)
- **现有主机工具。** 已缓存 10.0.17763.0 ARM 头文件和导入库、VC 14.15.26726 工具链、x86 Inf2Cat、x86/x64 SignTool、MakeCat、WinTrust 及 Inf2Cat 依赖。在 `.deps` 暂存区未发现散装 InfVerif、StampInf、MakeCab、DISM 或 HLK 测试包。现有构建脚本核对原版 15035 的内核和 SDPORT 导出，主机工具的架构与 INF 的目标架构是两个独立的选择。[WDK 主机工具清单与哈希](../.deps/wdk-rs5-catalog/manifest.json#L32) · [ARM 编译输入](sdmmc3-driver/build.py#L18)

本机用 .NET 10.0.15 执行未改动的 17763 托管 Inf2Cat（SHA-256 `8b6267018bc9961fd339f9ff49976072e955ccfc581d5373210b82afde184da7`），以 `/nocat` 复核其操作系统参数解析。下列命令给出在 WDK 主机上的对应写法。前两项退出码均为 255，原文 `Operating systems parameter invalid.`。第三项通过操作系统枚举校验，继续检查包文件。微软的公开 RS2 目标表也仅列 `10_RS2_X86` 和 `10_RS2_X64`。`6_3_ARM` 对应 Windows 8.1，RS3 以后的 ARM64 标记对应另一种机器架构。它们都不能证明 ARM32 Enterprise 15035 的包适用性。微软要求通过 INF 安装的 PnP 包使用 Inf2Cat 创建目录，同工作区其他项目曾生成的无签名 MakeCat 成员清单也没有提供这里的目标验证。[微软 Inf2Cat 目标表](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/inf2cat) · [微软对 MakeCat 使用范围的说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-makecat-to-create-a-catalog-file) · [早期工具试验](../touch-platform/README.md#L76)

~~~bat
Inf2Cat /driver:C:\Lab\MochaPackage /os:10_RS2_ARM /nocat
Inf2Cat /driver:C:\Lab\MochaPackage /os:10_ARM /nocat
Inf2Cat /driver:C:\Lab\MochaPackage /os:10_RS2_X86 /nocat
~~~

## 三种不同的签名途径

| 途径 | 对本目标的可采纳依据 |
|---|---|
| 微软正式生产签名 | 公开生产路径是 Windows Hardware Compatibility Program（WHCP）、对应目标的 HLK 测试结果及 Partner Center 提交。组织须具备已注册的 EV 代码签名证书，单次提交可使用符合门户要求且登记于账户的签名证书。优先接受微软或 OEM 已合法签发、原样完整、型号和资源匹配的包。对于新包，需要微软或授权 OEM 确认能够处理 **10.0.15035 ARM32 Enterprise Client** 的目标工具链、提交类别和签名信任。当前没有找到该预览目标的公开可提交标识或返回包。[微软生产与测试签名服务](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings) · [提交账户和证书要求](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs) |
| 微软 attestation 测试签名 | 微软现行说明将此类别用于 Windows 10 Desktop 及之后的测试场景。它不提供 WHCP 兼容性认证。其提交需要包含用于公司验证的目录文件，服务会重新创建并签署目录，追加微软 SHA-2 嵌入签名。普通桌面产品描述没有列出这个 ARM32 预览 SKU 支持的提交目标。只有门户实际接受该平台且返回的包在原策略下通过验证，才能给这个目标记为成功。[签署类别](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings) · [CAB 要求与微软回签行为](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation) |
| 平台自己的开发测试证书 | 微软常规 `TESTSIGNING` 流程要求测试系统明确启用测试签名并重启，PnP 安装还要验证测试包与发布者。归档部署 BCD 没有此设置。公开面向 Windows Server 2016/2019 的启动盘测试指南没有给 15035 ARM32 Enterprise 建立支持；微软现行 preproduction 签名的专门配置针对 Windows 11 22H2 及之后。在可丢弃的同版 PE 中，开发签名配置使运行时 CI 从 `0x301` 变为 `0x303`；相同按需服务请求从签名错误 `577` 变为 `1058`，两组均未观察到板级模块驻留。这是启动策略及一次加载请求的对照，不是成功加载、PnP 或默认策略信任证明。[不导入证书的成员验签](<../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/native-dev-signing-15035.json#L264-L299>) · [两次冷启动](<sdmmc3-driver/README.md#L189-L200>)。[TESTSIGNING 默认策略](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option) · [微软测试签名流程](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing) · [Server 的安装与启动测试指南](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/how-to-install-test-signed-driver-for-setup-and-boot) · [新式 preproduction 适用范围](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/preproduction-driver-signing-and-install) |

## 取得匹配签名包后的验收

1. **固定板级匹配和包内容。** 候选 INF 的 `Board.NTarm.10.0` 精确匹配 `ACPI\MOCH0003`，服务为 `mochasd3`。基础固件只报告 `PNP0D40`。项目的板级声明提供 `_HID MOCH0003`、兼容 ID `PNP0D40`、`0x700B0400/0x200`、GSI 51 和板级时钟信息。签名包应保留此专属匹配和完整原始成员。候选使用 `CatalogFile=mochasd3.cat`、关联服务标志 `0x2`、`StartType=3`、`System Bus Extender` 及旧版本兼容的服务 `BootFlags=0x8`（SD 启动时提升）。现有 15035 全局 `BootDriverFlags=0x1c`。已排除的 T40 绑定没有合适的板上资源。[板级 INF](sdmmc3-driver/mochasd3.inf#L9) · [板级 ACPI](sdmmc3-driver/SDC3.asl#L7) · [基础 ACPI](../build/mocha15035-storage/sdmmc3.asl#L14) · [原版启动标志](../build/win15035-sd-qemu/HANDOFF.md#L16) · [微软 AddService 与启动标志](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-addservice-directive)
2. **验证签名和每个成员。** 在具有适用 WDK、内核签名策略和可信根的 Windows 分析主机，记录收到的 INF、SYS、CAT 的 SHA-256 和签名者，验证目录及两个成员。若签发方提供嵌入签名，单独验证 SYS 的该签名，并记录证书链与时间戳。对启动关键路径优先取得具有可验证嵌入签名的返回包。仅有目录时，需要该目标的发布者说明及实际启动证据。微软关于发布版及旧测试版 boot-start 嵌入签名的位宽措辞各有适用范围，不能直接由 64 位规则推导 15035 ARM32 的全部行为。签后编辑 INF 的任何型号、服务或日期都需要重制目录并重新签署。[微软 SignTool](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/signtool) · [微软嵌入签名和 PnP 目录要求](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/embedded-signatures-in-a-driver-file)

~~~bat
signtool verify /v /kp mochasd3.cat
signtool verify /v /kp /c mochasd3.cat mochasd3.inf
signtool verify /v /kp /c mochasd3.cat mochasd3.sys
signtool verify /v /kp mochasd3.sys
~~~

1 MiB 修订已有单独的未签名送审包和回件检查。工作区根目录执行 `python3 -B mocha-uefi/build/mocha15035-storage/pio-1m/review/package_review_1m.py check-return /path/to/returned-driver --revision pio-1m` 可核对回件版本、成员及签名。待取得可信回件，再用同版 PE 在当前 UTC 验证目录，最后在默认策略的 Client 上实测内核加载和启动。历史 v2 的回件对应 `--revision v2`。[新版送审包](<../build/mocha15035-storage/pio-1m/review/Mocha-SDMMC3-PIO-1MiB-UNSIGNED-review.zip>) · [版本检查](<../build/mocha15035-storage/pio-1m/review/package_review_1m.py>) · [PE 只读成员验证](<sdmmc3-driver/README.md#L158>)

3. **在独立 Windows 镜像中正规暂存。** 下例是尚未执行的 Windows ADK 命令模板，`W:\` 应映射可丢弃测试磁盘副本的离线 Windows 根，`P:\Approved` 是通过验签的完整包。从第一次 `/Get-Drivers` 的结果取得实际的 `oemNN.inf`。查询 Provider、Class、版本及按该镜像报告的启动关键属性，保留 DISM 日志。早期 SD 系统卷依赖此驱动时，应在首次启动前暂存。[微软离线驱动维护命令](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/dism-driver-servicing-command-line-options-s14?view=windows-11) · [启动关键驱动的安装](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/installing-a-boot-start-driver)

~~~bat
Dism /Image:W:\ /Add-Driver /Driver:P:\Approved\mochasd3.inf
Dism /Image:W:\ /Get-Drivers /Format:Table
Dism /Image:W:\ /Get-DriverInfo /Driver:oemNN.inf
~~~

4. **在独立 QEMU 盘验客体信任，再验硬件匹配。** 以可丢弃覆盖层承接写入，记录客体中所选 INF、实际设备实例、服务 `mochasd3`、已加载的 SYS 和正常启动的卡子设备。可用下列只读命令留档，结合 `%SystemRoot%\INF\setupapi.dev.log` 的匹配与签名记录、CodeIntegrity 事件和服务加载状态。若只看到 DriverStore 中的包，只记录“已暂存”。早期 QEMU 对照使用 PCI 控制器 `1b36:0007` / 类 `080501`，现有绑定、卷挂载或旧测试均不能证明 `ACPI\MOCH0003` 的驱动已加载，也不能验证 Tegra124 的卡检测、时钟和 WP 行为。同版 PE 已有两个按需启动请求的观测，均未看到板级驱动驻留；它们不替代真实设备的 PnP 证据。后续使用系统自带的 `drvload.exe` 做了两组干净启动。两次均发布 `oem0.inf`，DriverStore 的三个文件均与开发包一致；调用前后均没有匹配设备、板级模块，调用后服务查询均返回 1060。[测试签名组启动回执](<../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-load-run2-15035.json#L479-L499>) · [PnP 的文件与设备回执](<sdmmc3-driver/README.md#L202>) · [早期 QEMU 控制器与覆盖层](../build/win15035-sd-qemu/HANDOFF.md#L7) · [SetupAPI 安装日志](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries) · [Code Integrity 事件](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/code-integrity-event-log-messages)

   单独的 SDHCI 模型通过 ACPI 发布 `MOCH0003`，启动 U 盘和 SD 卡各有自己的总线。官方开发测试签名组启动 v2 驱动，枚举到 `sdstor` 和磁盘。默认 BCD 组使用同一包，`drvload` 返回 0，SetupAPI 记录问题 52 和 `0xC0000428`，内核中有 0 份板级模块。目标 Client 的受信任签名和实体 Tegra 板上的绑定仍待实测。[模型上的策略对照和设备链](<sdmmc3-driver/README.md#L227>)

~~~bat
pnputil /enum-drivers
sc.exe query mochasd3
reg query HKLM\SYSTEM\CurrentControlSet\Enum\ACPI\MOCH0003 /s
wevtutil qe Microsoft-Windows-CodeIntegrity/Operational /rd:true /c:40 /f:text
~~~

## 在工作区复核

从项目根运行下列命令。程序读取源安装 WIM、归档的普通磁盘文件、两个已知 SHA-256 的固件及真实 Inf2Cat。它使用工作区内可用的 wimlib、mtools、hivex、pefile 与 Capstone，在临时目录提取 WIM 和 BCD，结束时清理。输出包括所有去重 SYS 的机器类型及 SDPORT 导入、候选 DriverStore INF、BCD 的哈希与四个策略元素、两个固件实际加载的变量名和相关 ARM 指令、Inf2Cat 的完整标识符。固件调用顺序依次为 `SecureBoot` 和 `SetupMode`，其数据指针分别指向置 0、置 1 的栈字节。Inf2Cat 的命令行拒绝结果可按前文另行重放。[复核程序](audit_sdport_signing.py)

~~~sh
/usr/bin/python3 -B windows-desktop/audit_sdport_signing.py
~~~
