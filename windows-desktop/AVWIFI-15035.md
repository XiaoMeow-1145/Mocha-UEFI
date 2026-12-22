# 小米平板 1 的内置扬声器和 Wi-Fi

> **历史 R2b 页面。R6 原卡不可安装下方旧五驱动离线包：它会把触控 0.2.0.0 加入系统，而 R6 要保留 0.2.1.0。** 也不要在 R6 上照做本页的旧固件启动、四驱动安装或信任步骤。已有 R6 桌面请转到 [R6 原卡 Wi-Fi 与扬声器指南](<AVWIFI-15035-R6.md>)，保持原启动方式，先双击只读 Check。

目标系统是小米平板 1（Mocha、Tegra K1）上的 Windows 10 Enterprise ARM32 build 15035。扬声器使用 Windows 的 WaveRT 播放端点，无线使用 Windows 的 WLAN AutoConfig。完整桌面包含这两套服务。用户确认这台平板已从含 SDMMC3 0.2.1.0 的 TF 卡进入桌面。扬声器播放和 Wi-Fi 连接的实机结果仍待确认。[系统盘记录](<../CURRENT.md>)

## 下载

| 文件 | 用途 |
| --- | --- |
| [R2b 五驱动离线 DISM 包](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/Mocha-Onboard-15035-R2b-DISM.zip>) | 用于系统副本离线暂存。包含四个 AVWiFi 驱动、匹配本版固件的触控驱动（`ACPI\MCHA0001`，0.2.0.0）及两张公开开发证书。 |
| [R2b 四驱动签名包](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/Mocha-AVWiFi-15035-ARM32.zip>) | 安装 SDMMC1 主控制器、内置扬声器、无线 SDIO 功能 2 和无线功能 1 网卡。压缩包已含 AVWiFi 公开证书及安装脚本。 |
| [板级启动固件](<../build/windows-avwifi-15035/board/mocha15035-sd-desktop-avwifi.img>) | 临时启动已有的外置 SD 桌面，向系统公布音频和无线硬件资源。竖屏、外置 SD 与触控沿用原有桌面固件。 |
| [AvCheck.exe](<../build/windows-avwifi-15035/check/AvCheck.exe>) | 在 ARM32 Windows 中播放低音量 440 Hz 测试音，检查播放时钟，或请求一次新的 Wi-Fi 扫描。 |
| [MochaWiFi.exe](<../build/windows-avwifi-15035/wifi/desktop/MochaWiFi.exe>) | 在桌面上列出和选择网络，可使用已保存的 Windows 配置或交互输入 WPA2 密钥。 |

五驱动离线包 SHA-256 为 `b1da7a899e77cf63be2aaa6cc7d2b063788c023c92894ac9784bb16af4cbf85f`，四驱动包 SHA-256 为 `20e76d64c5a0c3d895fa5c5d4ff3c3ed1aab8a3f76b95a1a046995179c9a0af3`。启动固件 SHA-256 为 `f980543895c5d02653fce636310deec4ae6bd3937ff2feebc952afc85a502ee9`。[离线 INF 与证书清单](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/DISM/MANIFEST.json>) · [四驱动签名及文件校验记录](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/VERIFICATION.json>)

| 公开开发证书 | Windows SHA-1 指纹 | 有效期（UTC） |
| --- | --- | --- |
| [AVWiFi R2b](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/Mocha-AVWiFi-15035-LOCAL-DEV.cer>) | `3be193ad5e4b90e91c48f627ad4907f8728f15a5` | 2017-02-09 00:00:00 至 2026-12-28 16:40:38 |
| [触控 0.2.0.0](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/DISM/Certificates/Mocha-Touch-15035-LOCAL-DEV.cer>) | `2a7f8281126ababedcdab8b2c1fedb6d6e5e0127` | 2017-02-09 00:00:00 至 2026-12-28 09:41:57 |

## 使用

1. 为 15035 Enterprise ARM32 测试系统副本启用测试签名。使用五驱动离线包时，用原版 DISM 按 SDMMC1、扬声器、无线 F2、无线 F1、触控的顺序暂存五个 INF，并在目标测试系统信任对应的两张证书。外置 SD 的 SDMMC3 启动驱动单独处理。[离线暂存清单](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/DISM/READ-ME.txt>) · [安装与回滚指南](<avwifi-package/GUEST.md>)
2. 上板时，从工程根目录按下方命令将固件临时载入 RAM。将 `SERIAL` 替换为该平板的 fastboot 序列号。固件会从外置 SD 的 EFI 分区启动系统。原先只含触控的固件缺少这版声卡和无线主控的 ACPI 节点。

~~~sh
fastboot -s SERIAL boot build/windows-avwifi-15035/board/mocha15035-sd-desktop-avwifi.img
~~~

3. 在测试桌面将四驱动 ZIP 解压到空目录，打开管理员 PowerShell，进入该目录执行以下两条命令。安装器提示重启时，从同一启动固件重新进入桌面。

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -CheckOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
~~~

4. 在设备管理器中按连接查看。声卡应匹配 `ACPI\MOCH0002`；无线主控应匹配 `ACPI\MOCH0001`。驱动按 `SD\VID_02D0&PID_4354&FN_2` 和 `SD\VID_02D0&PID_4354&FN_1` 分别匹配数据功能和网卡。记录实际枚举的 ID 和问题码。板上无线电源准备失败时，固件会略过无线主控节点，仍发布声卡与触控。[固件发布记录](<../build/windows-avwifi-15035/board/verification.json>)

## 怎样确认硬件可用

- **扬声器**　运行 `AvCheck.exe render 0`，按输出的端点 ID 确认选中了 Mocha 扬声器。有多个播放端点时，用对应索引替换 0。工具以低音量向端点提交测试音，检查缓冲区是否排空以及播放时钟是否前进。在 Windows 声音面板选中该扬声器，使用立体声配置中的左右声道测试分别听测机身两侧。[原生验收工具说明](<../audio-wifi-check/README.md>)
- **Wi-Fi**　启动 WLAN AutoConfig，运行 `AvCheck.exe wlan enum` 取得网卡的索引和 GUID，再运行 `AvCheck.exe wlan scan 0` 查看本轮扫描完成通知与热点数量。在驱动包目录运行 `.\observe.ps1 -ScanInterface <网卡GUID>`，记录测试热点的 BSSID。用 Windows 或 MochaWiFi 连接开放网络或 WPA2-Personal／AES 热点，核对当前 BSSID、DHCP 地址，并从该地址 ping 网关。若有工厂 MAC，可为该网卡设置 `MochaFactoryMac`。缺省时驱动依据 Windows 网卡实例生成稳定的本地单播 MAC。[安装与联网命令](<avwifi-package/GUEST.md>) · [无线固件与校准](<../wifi/README.md>)

## 已验证的范围

声卡的 ARM32 驱动在寄存器模型中实际执行了 WaveRT 播放、DMA 中断和停机流程。在 48 kHz、16 位立体声测试中，模型的 I²S0 输出了 8,894 帧，各帧与输入相符，停止后左右功放均回到静音和掉电状态。实机声压、左右声道和音质仍待听测。[声卡回放记录](<../build/windows-avwifi-15035/audio/arm-audio-replay.json>) · [模型 I²S0 采样](<../build/windows-avwifi-15035/audio/arm-audio-i2s0.wav>)

无线回放直接执行 R2b 四驱动包内的签后 F1 网卡驱动（0.2.0.1），其 SHA-256 为 `a856d5914d8f3818bca3cacc1053b74ed37855d348035abc91c3c90e7ff76a33`。在宿主 Unicorn 中，24 个地址用例全部通过，覆盖工厂 MAC、按网卡实例生成本地地址、配置异常及读取失败。[签后地址回放](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/address-armnt-signed.json>)

NDIS 回放执行同一驱动的 ARM32 回调，用模型提供 Windows 内核、NDIS 服务、SDIO 卡和无线对端。两次模型固件启动共处理 109 次 OID 请求，108 次异步完成，1 次无效端口请求同步返回。扫描频段、主动与被动扫描、关联、双向 EAPOL 和数据收发检查均通过。Windows 15035 来宾中的实际加载、板上无线卡的 SDIO 枚举、射频扫描、WPA2 关联和 DHCP 仍待验证。[签后 OID 回放](<../build/windows-avwifi-15035/package/releases/avwifi-ca4aa5e3-r2b/ndis-regression-signed.json>) · [BCM4354A1 原厂文件来源](<../build/windows-avwifi-15035/oem/provenance.json>) · [固件传输与协议回放](<../build/windows-avwifi-15035/wifi/evidence/model.json>)
