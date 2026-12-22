# Windows 10 Enterprise ARM32 15035 客体验收

使用原版 install.wim 索引 1 的可丢弃测试系统或其副本。仅在测试客体以管理员身份执行 BCD、证书和驱动安装命令。宿主的构建和复验只需普通用户。板端应具备与输入 INF 的 Hardware ID、供电和总线资源相符的设备。打开 RELEASE.json，按 packages[].inf_details 的模型、服务、接口、Include/Needs 确认所需的父总线和收件箱组件。

## 安装当前发布

1. 从交付方取得整包 ZIP 的独立 SHA-256，在客体中执行下面第一条命令并逐字比对。将 ZIP 解压至空的 D:\AVWiFi。以下示例使用 cmd.exe，盘符可替换。
2. 如果 RELEASE.json 的 certificate 有值，在该测试客体执行下面 BCD 查询和设置。若 Secure Boot 策略拒绝该设置，使用项目已准备的 test-signing 客体启动项。重启进入同一客体，在运行状态下再查询当前启动项。本包的本地叶证书有效期见 manifest 中的 valid_utc，覆盖项目的 2017-03-01 客体时钟。安装前确认客体日期在有效期内。
3. 在解压目录运行 CheckOnly。它会检查发布清单中每个驱动文件的 SHA-256，以及正在运行的内核 Code Integrity 位。正式运行安装器时，它仅在有本地签名包时才把此发布的公钥证书导入客体 LocalMachine 的 Root 和 TrustedPublisher，按清单顺序对各 INF 执行 pnputil /add-driver ... /install。安装器报告 3010 时重启。

~~~bat
certutil.exe -hashfile D:\Mocha-AVWiFi-15035-ARM32.zip SHA256
bcdedit.exe /enum {current}
bcdedit.exe /set {current} testsigning on
shutdown.exe /r /t 0
~~~

~~~bat
cd /d D:\AVWiFi
bcdedit.exe /enum {current}
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -CheckOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
pnputil.exe /enum-drivers
~~~

厂商签名包原样进入 Driver Store 并由客体执行签名链、时间和策略判定。安装器不导入第三方发布者证书。Windows 关联设备时还会比较 rank。记录对应的 oemNN.inf、实际选中的服务、硬件 ID、设备问题码和 %SystemRoot%\INF\setupapi.dev.log 的安装段。检查设备管理器的“按连接查看”。驱动包暂存成功以后仍可能没有匹配的设备。Code 52 或 0xC0000428 可以从 SetupAPI 日志和 CodeIntegrity/Operational 事件定位。

## 在客体启动前预暂存驱动

从另一台可丢弃 Windows 维护客体操作已经展开的 Enterprise 15035 **测试副本**。下例 W: 是该副本的 Windows 分区，S: 是同一副本的 EFI 分区，D: 是经过 ZIP 摘要复验的发布目录。先用 DISM 确认 W: 的 Edition，再列举 S: 上具体的 OS loader GUID。普通的 {current} 在这里指向维护系统，不能用来选择目标。

~~~bat
dism.exe /Image:W:\ /Get-CurrentEdition
bcdedit.exe /store S:\EFI\Microsoft\Boot\BCD /enum OSLOADER /v
bcdedit.exe /store S:\EFI\Microsoft\Boot\BCD /set {TARGET_LOADER_GUID} testsigning on
dism.exe /Image:W:\ /Add-Driver /Driver:D:\AVWiFi\packages\01\<INF_FROM_RELEASE>
dism.exe /Image:W:\ /Get-Drivers /Format:Table
~~~

对需要预暂存的每个 INF 按 RELEASE.json 顺序重复 Add-Driver；把原封的解压目录及本次发布的公开 CER 放进目标可访问位置。若维护环境对本地叶返回签名信任错误，可直接进入目标客体，由 install.ps1 执行导入和暂存。首次真实启动仍执行前节的 CheckOnly 和 install.ps1，完成目标内核 CI 核验、本机 Root/TrustedPublisher 导入、PnP 匹配。这里的“本机”指已经从 W: 启动的测试客体。此项目的 WLAN 主控制器与音频驱动均可在该客体桌面运行后安装。无需修改物理启动盘或宿主机证书仓。

## 声音

运行下列命令查看 Media/AudioEndpoint 设备、驱动服务、MMDeviceEnumerator 注册、Render 端点 DeviceState、可用 WaveOut 数及客体 Windows Audio 服务。选择 D:\AVWiFi 下的观测脚本。先观察，再根据下方命令播放。

~~~bat
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\observe.ps1
control.exe mmsys.cpl,,0
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\observe.ps1 -PlayChime
~~~

在播放面板选择板上扬声器为默认播放设备，并使用低音量。确认声卡的 ConfigManagerErrorCode=0、对应 `SWD\MMDEVAPI` 播放设备、Render 中 DeviceState 的 ACTIVE 位和 WaveOut 设备数，然后播放客体自带的 chimes.wav。将声音与实际机身扬声器对应，记录左右声道听测或麦克风录音、音量、板号及时间。远程桌面和虚拟声卡在同一系统也会生成端点。通过物理听测或录音才能确认机身扬声器出声。

## WLAN

板用完整发布按 SDMMC1 主控制器、MochaAud 音频、MochaSdio 的 FN_2 数据传输、MochaWlan 的 FN_1 网卡顺序暂存。在设备管理器中沿父控制器逐级核对两个独立 SDIO 子设备，确认 `SD\VID_02D0&PID_4354&FN_2` 使用 MochaSdio，`SD\VID_02D0&PID_4354&FN_1` 使用 Net 类 miniport，并分别记录问题码。仅含前三项的 staging 包可验收主控、音频和传输层。WLAN 默认使用本地管理地址，MochaFactoryMac 为可选设置。WlanSvc 为按需启动，在该客体中按需启动后再观察。

~~~bat
sc.exe qc WlanSvc
sc.exe qc Wcmsvc
sc.exe start WlanSvc
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\observe.ps1
netsh.exe wlan show drivers
netsh.exe wlan show interfaces
netsh.exe wlan show networks mode=bssid
~~~

真正的扫描需要当前已启动的 WLAN 接口、一次新的 WlanScan、同一接口的 ACM scan_complete 通知，以及随后读取的 BSS 或可用网络列表。记录这次扫描发现的实验 AP SSID/BSSID。netsh 的列表也可能来自缓存。可用此包的脚本对指定接口 GUID 请求新扫描，并从 WlanGetNetworkBssList 返回本轮 BSSID。GUID 取自 netsh wlan show interfaces。

~~~bat
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\observe.ps1 -ScanInterface "{INTERFACE-GUID}"
~~~

使用已配置且获准测试的实验 AP profile；如需添加，将含凭据的配置只保留在客体内。下面的名称替换为真实 profile、网卡和网关，记录 association 后的接口 SSID/BSSID、地址、网关及经过该接口的流量。

~~~bat
netsh.exe wlan add profile filename="D:\Lab\lab-profile.xml" user=current
netsh.exe wlan connect name="lab-profile" interface="Wi-Fi"
netsh.exe wlan show interfaces
ipconfig.exe /all
ping.exe -4 -S <WLAN_IPv4> <LAB_GATEWAY_IPv4>
~~~

连接请求返回后轮询 show interfaces，直至同一网卡显示 connected 和正确的实验 AP。获取地址和可复现的数据收发是独立的一步。若需验证上网，再从该网卡测试允许访问的实际目标。使用接口选择或断开其他数据通路，避免把有线连接误认成 Wi-Fi。保存 guest 输出、时间、设备绑定及实验 AP 一侧的关联记录。

## WinPE 范围与清理

原版 boot.wim 索引 1 和 2 都有 AudioEndpointBuilder/Audiosrv、MMDevice 和 WaveOut 导出，但都缺少桌面 wavemapper/msacm32.drv 和音频控制面板。已有活动端点时，自带原生 ARM32 程序可以按明确设备索引尝试 WaveOut 或使用 WASAPI。这两个 PE 缺少 WlanSvc、Wcmsvc、NativeWifiP、WdiWiFi、wlanapi.dll 及 netsh WLAN helper，因此无法在原版 PE 做 WLAN 扫描或连接。完整联合验收以 Enterprise 索引 1 为目标。

完成后可丢弃测试快照。若复用客体，通过 pnputil /enum-drivers 对照这次发布的 INF、提供者、版本和原始名称，卸载相应的 oemNN.inf。仅在该叶证书最后一次使用后，按 RELEASE.json 提供的 thumbprint 删除它。

~~~bat
pnputil.exe /delete-driver oemNN.inf /uninstall
certutil.exe -delstore TrustedPublisher <THIS_RELEASE_THUMBPRINT>
certutil.exe -delstore Root <THIS_RELEASE_THUMBPRINT>
~~~
