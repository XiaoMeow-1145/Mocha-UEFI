# Mocha SDMMC3 / Windows 10 ARM32 15035：未签名复核包

**仅供驱动和签名资格复核，不是可部署的发布包。** This ZIP is a review envelope, not a signed CAB, HLK submission or installable release. No Windows system binaries, firmware, disk images, certificates or private keys are included.

## 包里有什么

- `driver/` 只含 [INF](<driver/mochasd3.inf>)、[ARMNT 内核驱动](<driver/mochasd3.sys>) 和[未签名目录](<driver/mochasd3.cat>)。目标为 Xiaomi Mocha / Tegra124，Windows NT `10.0.15035.0 ARM32`，外置 SDMMC3。硬件 ID 为 `ACPI\MOCH0003`，兼容 ID 为 `PNP0D40`；INF 只显式绑定前者。不是 ARM64 或 Windows RT 8.1 包。
- [目录记录](<review/catalog.json>) 分列文件 SHA-256 和 CAT 成员 SHA-256。INF 按全文计算；SYS 成员按 PE Authenticode 规则跳过校验和字段、证书目录项及可选证书表。两种 SYS 哈希不同是正常的。CAT 由原版微软 WDK 17763 MakeCat 生成，PKCS#7 SignerInfos **为空**。工具来源不是包的签名者。
- [构建清单](<review/build.json>) 记录两次一致构建及目标导入；[功能用例](<review/functional.json>) 记录 12 组 ARM 驱动回调、7 组 15035 原版 SDPORT 联合用例和 7 项板级 ACPI 模拟检查；[目标接口](<review/target-15035.json>) 记录原版端口和存储子设备绑定。它们不是实机加载、NTFS 写入或桌面启动证据。[CDF](<review/mochasd3.cdf>) 是目录定义，不是证书。
- 在解包目录运行 `sha256sum -c SHA256SUMS` 检查[所有文件](<SHA256SUMS>)。传输前后另比对整个 ZIP 的 SHA-256；包内清单不是外部信任锚。MakeCat 可写入新的目录标识和时间，重建时应比较驱动字节和成员哈希，而不是要求新 CAT 的原始哈希不变。

## 给签名方 / OEM 的问题

1. 是否有明确覆盖 **Windows 10 ARM32 预览版 15035、内核模式、启动所需 SD 主机** 的受信渠道？现代 Windows/ARM64、RT 8.1 或桌面应用的签名不能代替这个回答。请按渠道要求提供目标说明及完整回件；本 ZIP 不是可原样提交的官方容器。
2. 如有原厂替代，请提供原始出处、版本、完整 INF/SYS/CAT、支持控制器和板型。通用兼容 ID、同一厂商或邻近 SoC 不够；例如原厂资料中 NVIDIA 硬件 ID 也可指向微软的 sdbus。Mocha 的控制器地址为 `0x700B0400`、GSI 51，有板级时钟和卡检测，没有机械 WP 开关。必须保留卡自身 CSD 永久/临时写保护与命令错误。
3. 签名回件要重新核验来源、签名者和信任链、CAT 与最终 INF/SYS 的对应关系。签名方可能重建 CAT、给 SYS 加嵌入签名；应单列回件哈希和差异，不能简单沿用原清单。在有 WDK 的 Windows 上，可在**签名回件**的驱动目录作只读预检（当前未签名包不应通过）：

~~~bat
signtool verify /v /kp /c mochasd3.cat mochasd3.sys
signtool verify /v /kp /c mochasd3.cat mochasd3.inf
~~~

宿主机结果不能代替 15035 的正常启动信任策略。回件通过预检后，才在独立测试卡上检查目标实际选中的驱动、代码完整性、启动加载、NTFS 系统卷可写挂载，以及重启后的读回。保留原卡和原始启动策略；只为验包不需要操作平板。

## 来源与许可

板级实现来自 Mocha board project。已链接的 SDHC 帮助例程源自 [Microsoft Windows Driver Samples，固定提交](https://github.com/microsoft/Windows-driver-samples/tree/96eb96dfb613e4c745db6bd1f53a92fe7e2290fc/sd/miniport/sdhc)，Copyright (c) 2002-2014 Microsoft Corporation，依 [Microsoft Public License](<notices/Microsoft-Sample-LICENSE.txt>) 使用。另见[微软驱动签名渠道说明](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings)；通用说明不代表已确认覆盖 15035。
