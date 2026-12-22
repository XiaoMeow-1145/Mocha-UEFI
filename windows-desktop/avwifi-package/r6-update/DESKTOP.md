# 小米平板 1：R6 原 TF 卡桌面上的扬声器与 Wi-Fi 增量包

只适用于已经能正常启动、轻点及拖动的 Mocha 原 TF 卡，Windows 10 Enterprise ARM32 build 15035。不要在 PC、WinPE 或其他平板上运行。本包仅更新扬声器、BCM4354 的 F2 传输和 F1 无线网卡；不更新固件、触控、启动、存储或无线主控。无需刷盘。请先保留原有系统卡备份、R6 桌面启动文件和本包；测试时考虑使用备用卡。签名、原版系统导入表和主机模型通过，不等于在这台平板上联网或听见声音。

## 第一步：只查看，不安装

1. 在可信任的电脑上核对发布方**另行提供**的 ZIP SHA-256。文件名为 `Mocha-R6-AVWiFi-Update.zip`。可用 Windows PowerShell 的 `Get-FileHash -Algorithm SHA256`；不要把包内自己提供的值当成独立依据。
2. 在平板桌面上将 ZIP **全部解压**到一个新的本地文件夹。不要在 ZIP 预览里直接打开。双击 `Check.cmd`（可能仅显示“Check”），等窗口停住，拍下完整结果。可选：在命令行独立校验时提供下文的 `-ManifestSha256`。检查不会安装驱动、导入证书、更改启动设置或要求重启。若现有脚本策略阻止执行，请停下，不要降低策略。
3. 看 `Protected` 行的触控和 TF 控制器是否通过。三行 `Role` 中，`previousStore=oem…` 是旧驱动已暂存；`binding=absent` 是当前没枚举到设备；`R2b` / `candidate` 是当前绑定的驱动；`problem=0` 仅表示设备管理器未报问题。缺少父控制器的启动记录时，F1/F2 可以暂存，但无法证明确有网卡可用。若红字报错、本机不是该版本、校验不符，停下并保留窗口照片。

## 决定安装后

仅在这台开发平板桌面用**已经以管理员身份打开的原生 Windows PowerShell**。切换到已解压目录。用发布方通过独立渠道给出的六十四位 SHA-256、四十位证书指纹替换下方占位符。先验证 ZIP；如解压后文件由他人提供，还应先独立核对脚本 SHA-256。不要运行旧版整包的安装脚本。本包不会修改 CI、BCD、Secure Boot 或脚本执行策略，不会自动添加证书；已启用的开发测试签名状态和正常的 CI 执行是前提。若策略/证书的有效期不符，请停止；不要更改时钟。

~~~powershell
$manifest = '<UPDATE.json 的独立 SHA-256>'
.\Update.ps1 -Mode Check -ManifestSha256 $manifest
~~~

如果 `new trusted=False`，信任操作是**可选且单独授权**的。它把这一张明确指定、不可签发其他证书的本地开发公钥证书放入**平板** LocalMachine 的 Root 与 TrustedPublisher。Windows 将信任该签发者有效的代码签名，这不是微软/WHQL 签名。不同意时不安装。不在 Linux 构建机、PC 或生产设备导入任何证书。如 `previous trusted=False`，只有在明确接受旧 R2b 叶证书且独立核对它的值后，才运行第二个 Trust 命令；否则停止。这两项均不会安装驱动。

~~~powershell
.\Update.ps1 -Mode Trust -TrustTarget New -ManifestSha256 $manifest -LeafSha256 '<新证书 DER SHA-256>' -Thumbprint '<新证书指纹>'
# 仅旧证书尚未受信任时，旧值必须和发布方独立记录一致：
.\Update.ps1 -Mode Trust -TrustTarget Previous -ManifestSha256 $manifest -LeafSha256 '5fea4c9747fb0e7efb5a758f91e5d25fbbaadffde75eb686cf90689446359116' -Thumbprint '3be193ad5e4b90e91c48f627ad4907f8728f15a5'
~~~

指定一个**尚不存在**、空间充足的本地目录用于保存旧 OEM 驱动导出及更新前状态；请保留该目录。程序先核对正在使用的 R6 触控 0.2.1.0 与 SDMMC3 签名文件，并检查旧 SDMMC1 主控在 DriverStore 的 INF/SYS/CAT；主控如果没有枚举，允许暂存无线包。如果旧主控包缺失或不同则拒绝继续，本包不会给其他卡补装主控。随后核对各包签名，并导出且验证旧驱动包，再按扬声器、F2、F1 顺序提交各自一个明确的 INF；不强制绑定。

~~~powershell
.\Update.ps1 -Mode Install -ManifestSha256 $manifest -BackupDir 'C:\MochaR6-Before-01'
.\Update.ps1 -Mode Check -ManifestSha256 $manifest
~~~

系统要求重启时不会自动重启。请退出并从相同 R6 桌面固件正常启动，重新运行 Check，再用**新的**备份目录重跑同一操作。若引用计数、签名或设备状态使 Windows 拒绝操作，请停下并保留 `%SystemRoot%\INF\setupapi.dev.log` 及设备管理器问题码。不要强删、更改策略或更改 TF 启动设备。Windows 将分三次提交驱动，不是一次原子切换；中途退出时，可以选择继续或回退。

## 回到发布前的 R2b 版本

回退使用随包携带且按字节保留的 R2b 签名包：扬声器 0.1.0.0、F2 0.1.0.0、F1 0.2.0.1。核对独立的清单散列和旧证书后，先暂存旧版；按 F1、F2、扬声器倒序仅卸载**与本次新版 INF/SYS/CAT 全部吻合**的 OEM 包，再依次让 Windows 选择旧版。不会请求强制或递归删除。原卡上历史编号不是当前系统的通用编号，切勿照抄。不要移除仍在使用的证书；即使只回退本次驱动，旧 R2b 证书也仍用于原无线主控。

~~~powershell
.\Update.ps1 -Mode Rollback -ManifestSha256 $manifest -BackupDir 'C:\MochaR6-Rollback-01'
.\Update.ps1 -Mode Check -ManifestSha256 $manifest
~~~

## 真机验收（未执行）

重启后确认原卡启动、触控轻点/拖动正常；在设备管理器（按连接查看）记录 ACPI\MOCH0001 无线父控制器、不同的 FN_2、FN_1 子设备和 ACPI\MOCH0002 音频的提供程序、驱动版本和问题码。用桌面的网络列表搜索一个已知热点，通过正常界面连接，完成 DHCP、到网关/局域网的双向流量并在睡眠唤醒后重复；不要在日志中放个人密码。用“声音”控制面板选择内置扬声器，先低音量播放测试音，亲耳确认、不失真；静音和恢复、睡眠/唤醒后再测。网卡条目、播放光标、端点图标或模型通过都不是上述硬件验收。
