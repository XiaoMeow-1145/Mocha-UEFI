# Mocha 触控内核驱动本地开发签包

## 0.2.1.0 · 修订 3 PE 与外置 TF 桌面

Windows 10 ARM32 15035 使用同次签发的 [ZIP](<release-0.2.1.0/Mocha-Touch-VHF-0.2.1.0-ARM32-15035-LOCAL-DEV.zip>) 和[公钥证书](<release-0.2.1.0/Mocha-Touch-15035-LOCAL-DEV.cer>)。ZIP SHA-256 为 `f0493aa91b990d6aeee44e96fbb0d6a412cfba013bb9eab639ac59bf732ef379`，证书指纹为 `4b5aaac0dcba2df3ab38ddd32dc3e54385ed38f5`。本地开发证书覆盖 2017-02-09 00:00:00 至 2026-12-28 19:34:34 UTC，签发方式为无 TSA 时间戳。

从本目录运行 `/usr/bin/python3 -B issue.py --version 0.2.1.0` 可复验已签发制品。各文件与目录成员摘要、15035 映像对照和配套 PE 分别见[签名回执](<release-0.2.1.0/HOST-CHECK.json>)、[哈希清单](<release-0.2.1.0/SHA256SUMS>)、[目标环境](<release-0.2.1.0/TARGET-15035.json>)和[临时 PE](<../../windows-desktop/touch-pe/README.md>)。

## 0.2.0.0 · 归档

目标是 Windows 10 ARM32 15035，版本 0.2.0.0。向测试人员分发同一次签发的 [ZIP](<release-0.2.0.0/Mocha-Touch-VHF-0.2.0.0-ARM32-15035-LOCAL-DEV.zip>) 和 [公钥证书](<release-0.2.0.0/Mocha-Touch-15035-LOCAL-DEV.cer>)。本次发布使用独立的 RSA-3072 自签名代码签名证书。先前 SD 开发包的签名脚本使用一次性私钥，留存的是公开证书。触控签包沿用这一做法，私钥只写入进程的匿名内存文件，签完 SYS 和 CAT 后关闭。

| 项目 | SHA-256 |
| --- | --- |
| ZIP | `8893f714808beb7a2c2c66e6adfb872e542202e8b6c49b8399e3eaa19a772daf` |
| 公开 DER 证书 | `388aaa2a83432d8021638f5c41c1be09a586304766b5c9106320aeb075f2637e` |
| 签名 SYS | `94a7f0a939a32a03b457e70bc8b870969cfe3bd9be21bbf6832399c14a39d1a2` |
| CAT | `29c90e6ab3a95de822adef0e67be5cdefc829f2c33a259b10b2ab21d1d321a86` |
| INF | `28eabbe7650c97ba6a38736c648b0f24bf68b21099dac5f35553cc53a49e2178` |

Windows 证书指纹为 `2a7f8281126ababedcdab8b2c1fedb6d6e5e0127`。公钥 SPKI SHA-256 为 `400ad0b98d20c405a43b8d7c97bbe0455bb15d1aeedc061ee11cba518b5d7541`。有效期为 2017-02-09 00:00:00 至 2026-12-28 09:41:57 UTC，覆盖项目 2017 年的 WinPE 时钟。验签按证书有效期进行。这次签发采用无 TSA 时间戳的开发配置。[签名详情](<release-0.2.0.0/HOST-CHECK.json>) · [完整校验清单](<release-0.2.0.0/SHA256SUMS>)

## 来宾安装

在启用了 TESTSIGNING 的一次性来宾中，以管理员身份将证书导入 LocalMachine Root 和 TrustedPublisher。WinPE 用 `drvload`，Enterprise 用 `pnputil /add-driver … /install`。原始 PE 可使用同一 15035 Enterprise 的 ARM32 CertUtil 和依赖，项目已准备的测试 PE 提供 `X:\Mocha\certutil.exe`。完整命令、证书散列核对、设备检查与卸载见 [来宾安装说明](<release-0.2.0.0/GUEST.txt>)。

驱动匹配 `ACPI\MCHA0001` 或 `ROOT\MCHA0001` 源设备，使用 KMDF 1.21，并在设备 LowerFilters 中追加系统 `vhf`。原始 Enterprise 与 Setup PE 均包含 ARMNT HID/VHF 驱动，VHF 服务为按需启动，两个 KMDF 二进制版本均为 1.21.15035.0。最终 SYS 的直接导入在两个映像中均有导出，ARM HID 类映射包含 `hid_device_up:000d_u:0004`。安装验证检查源设备状态、HID 子设备与实际触摸输入。[目标镜像核验结果](<release-0.2.0.0/TARGET-15035.json>)

## 复验与重新签发

以下命令从本目录运行。它们使用当前仓库的已固定 EWDK、SD 签名工具、原始 15035 映像和既有 QEMU 来宾环境。首次提取 ARM 版 SignTool 时，脚本按原版 EWDK 文件范围从微软 HTTPS 下载并校验 SHA-256。原生核验用新建的临时 FAT 虚拟盘，证书只写入来宾的 RAM 注册表。

```sh
(cd release-0.2.0.0 && sha256sum -c SHA256SUMS)
/usr/bin/python3 -B issue.py
xvfb-run -a /usr/bin/python3 -B wdk_check.py
/usr/bin/python3 -B stage_arm_signtool.py
/usr/bin/python3 -B native_check.py --output /tmp/mocha-touch-native-new.json
```

`issue.py` 对已发布目录执行复验。独立重新签发时，先确认新目录尚不存在，再运行以下命令。新证书、签名时间与 CTL 标识随这次签发变化，应连同新哈希一起交接。相同签名产物的 ZIP 可逐字节复现。复验重新签发的包时，给原生验证脚本传入 `--archive` 和此次交接的 `--sha256`。

```sh
xvfb-run -a /usr/bin/python3 -B issue.py --issue --output /tmp/mocha-touch-new-release
```

签包脚本固定最终编译产物的 SHA-256，调用微软 RS5 MakeCat 生成具备 INF、SYS 两个文件成员的目录，通过项目 SD 路径的 osslsigncode 分别为 SYS 和 CAT 签名，使用原公钥核验签名、PE SIP 摘要和全部目录成员。RS5 Inf2Cat 附带的 Windows 10 目标表只列出 x86、x64、ARM64。本包使用明确列出成员的 MakeCat CDF。[签包脚本](<issue.py>) · [项目目录定义](<../../touch-platform/MochaTouchVhf.cdf>) · [微软工具来源与旧版本目标说明](<../../touch-platform/README.md>)

微软 LINK /DUMP 对最终 SYS 报告 `1C4 machine (ARM)`、`10B magic # (PE32)` 和 `1 subsystem (Native)`。Windows 15035 对前后两次信任状态的观测显示，导入此证书后，CAT、嵌入式 SYS 和两项显式目录成员的通用 WinVerifyTrust 均返回 0。原版内核驱动信任策略仍返回 `0x800B0109`。错误配对的微软盘驱动在通用目录成员核验中返回 `0x800B0100`。[微软 LINK 记录](<WDK-LINK-ARMNT.json>) · [原生 WinTrust 记录](<NATIVE-WINTRUST.json>)

同一来宾还运行了原厂 EWDK ARM32 SignTool。`verify /pa` 对嵌入式 SYS、整份 CAT 与两个 `/c` 目录成员的退出码均为 0，四项报告中的签名证书指纹相同。将同一 CAT 配给系统 `disk.sys` 时，SignTool 返回 1。默认成员选择使用 SHA-1 兼容记录。在新的 15035 来宾中显式运行 `/hash SHA256 /c`，INF 和 SYS 也都返回 0，二者的摘要与 MakeCat 输出完全匹配，错误配对返回 1。[SignTool SHA-256 原始输出](<WDK-SHA256-15035.json>) · [默认成员算法输出](<WDK-SIGNTOOL-15035.json>)
