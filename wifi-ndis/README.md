# Mocha BCM4354 Native Wi-Fi 前端

**F1 0.2.0.5 候选（12 月 13 日，未签名、未上板）：** 在 0.2.0.4 之上，发包时 SDIO 写本身出错，也不再直接停掉无线。做法照上游 brcmfmac：先中止 F2、终止写帧；控制命令用同一个序号重写，最多共写 3 次；数据帧不重发，这一次发送报失败。连续 8 次写出错，或收拾本身出错，仍然停止，交给 0.2.0.3 的自动重启。F2 不变。[改法、回归与哈希](../wifi/f1-0.2.0.5/README.md)

**F1 0.2.0.4 候选（12 月 13 日，未签名、未上板）：** 在 0.2.0.3 之上，收包时 SDIO 读本身出错，不再直接停掉无线。做法照上游 brcmfmac：先中止 F2、终止读帧；帧头、控制帧和事件帧请固件重发（NAK），等固件回报处理完再接着读；数据帧和聚合帧丢弃。连续 8 次出错，或 1 秒内等不到回报，仍然停止，交给 0.2.0.3 的自动重启。F2 不变。[改法、回归与哈希](../wifi/f1-0.2.0.4/README.md)

**F1 0.2.0.3 候选（12 月 12 日，未签名、未上板）：** 在 0.2.0.2 之上改了两处。收包：帧头不可信时终止读帧后继续，整帧内容用不了时丢弃，扫描结果里不合规的单条 BSS 跳过，不再因为一帧出错就停掉整个无线。故障处理：后端停止后释放 F2、报无线关，2/4/8 秒后自动重新下载固件，最多 3 次。F2 不变。[改法、回归与哈希](../wifi/f1-0.2.0.3/README.md)

**0.2.0.2 候选版：** 从[独立构建和回归说明](../wifi/SDIO-STARTUP.md)构建配套 F1 和 F2。该说明包含与原 R2b ARM 二进制的离线对照；下文原构建目录中的回执和 Windows 记录属于之前版本。

这是 Windows 10 ARM32 build 15035 的 F1 Net 类候选驱动。F1 注册 NDIS 6.30、Native 802.11、Extensible Station。目标镜像里的 NativeWifiP 以 `wlan` 下层媒体绑定。WlanSvc 使用该接口向 miniport 发起操作。应用层验收入口为 `WlanScan`、`WlanGetNetworkBssList`、`WlanConnect` 和连接通知。F1 INF 只匹配 `SD\VID_02D0&PID_4354&FN_1`。独立 F2 System 驱动提供同卡的 SDIO 数据功能接口。[F1 INF](MochaWlan.inf) · [目标 NativeWifiP INF](../build/windows-avwifi-15035/wifi-ndis/witness/netnwifi.inf.txt)

## 构建与复核

从项目根目录执行。构建器使用项目已有的 ARM EWDK、LLVM、15035 WIM、NDIS 和 SdBus 导入库，以及后端构建回执所指向的 FullMAC 静态库。ARM 模型使用 Python、Unicorn 和 pefile。构建器在发布目录下创建临时目录，发布 ARMNT SYS、Unicode INF、同次链接 MAP 与 JSON 回执。[构建器](build.py) · [构建回执](../build/windows-avwifi-15035/wifi-ndis/build.json)

```sh
python3 -B wifi-ndis/build.py
python3 -B wifi-ndis/model.py
python3 -B wifi-ndis/tests/ndis_regression.py
python3 -B wifi-ndis/tests/power_15035.py
```

构建器对候选 SYS 的每个命名导入查 15035 对应 ARMNT 模块的导出，对镜像自带的 nwifi.sys 做相同检查，并核对目标 INF 中的过滤器服务与媒体范围。回执记录 SYS、MAP、INF 和后端库的 SHA-256。此构建器输出的 SYS 未签名。[构建回执](../build/windows-avwifi-15035/wifi-ndis/build.json)

## 运行行为

- F1 先向 NDIS 注册为已断开。PASSIVE_LEVEL 工作线程枚举同卡 F2，迟到时每秒重试。F2 出现后下载原厂固件和校准数据，按实际启动结果指示 PHY 就绪。D3 和软件关机停止两功能并释放 F2 引用。缺少 F2 的扫描最多等待约 30 秒。[F1 生命周期](adapter.c) · [SDIO 系统接口](../wifi/sdbus_io.c)
- 主动、自动与被动扫描均可带 forced 标志，接受通配或单个目标 SSID。ERP 指 2.4 GHz，OFDM 指 5 GHz。单频段请求用固件给出的合法频道表。自定义每 PHY 信道、探测 IE 和 restricted scan 返回不支持。BSS 记录来自 ESCAN，扫描完成后可供枚举。单次最多发布 64 个 BSS；已观测的其他频段候选最多保留 120 秒，可用于后续关联。[OID 实现](oids.c) · [扫描和关联](station.c)
- 支持基础设施 STA 的开放网络及 WPA2-Personal / CCMP。Windows 提供身份验证、加密套件、目标 SSID/BSSID 和关联 IEs。收到固件关联和链路事件后提交连接结果，有观测到的关联帧正文时一并上报。Windows 提供 EAPOL 和临时密钥，受控端口关闭时仅 EAPOL 可通过。授权后，普通三地址数据通过 Native 802.11 NBL 与 SDPCM/BDC 收发。[数据与受控端口](station.c) · [前后端 C 接口](../wifi/fullmac.h)
- 注册的 PHY 为 ERP 和 OFDM，报告最大速率 54 Mb/s。实际协商速率未知。RX 上报的 RSSI 与频道来自所选 BSS 的观测。原厂 v109 BSS 记录缺少 TSF 时，关联完成中的信标正文留空。隐藏网络需通过定向扫描获得可匹配的 SSID。[能力声明](attrs.c) · [BSS 与接收元数据](station.c)
- 站点 MAC 优先取有效的每机 `MochaFactoryMac`。该值缺失时从适配器 `NetCfgInstanceId` 派生本地管理的单播地址。这一地址一致用于 NDIS、NVRAM 和固件。显式配置的工厂地址无效时，初始化返回错误。[地址选择](address.c)

## 验证边界

最小回放直接执行 SYS 的 Thumb 指令，以模型提供 NDIS 调用与 FullMAC 回调。独立回放从注册的 NDIS 回调进入真实工作线程、FullMAC、固件下载及 SDPCM 路径，内核、SdBus、卡和接入点由模型提供。电源回放另测 F2 延迟出现、关联后的 D3、D0 再下载、软件关机中止扫描、缺卡超时和引用释放。[最小前端模型](model.py) · [组合回放](tests/ndis_regression.py) · [电源回放](tests/power_15035.py)

0.2.0.1 签前 SYS 的组合回放执行了 109 个 OID 请求，108 个异步完成，另一个验证无效端口。记录了 61 条 NDIS 指示、10 个发送完成和 5 个接收 NBL。电源回放在 D3 前后都验证了授权后的双向报文，三次启动获得并释放了三个不同 F2 文件引用。两份 JSON 都含所执行 SYS 和同次 MAP 的摘要。[组合回放结果](../build/windows-avwifi-15035/wifi-ndis/validation/candidate-regression.json) · [电源回放结果](../build/windows-avwifi-15035/wifi-ndis/validation/power-armnt.json)

实际 15035 内核调度、NativeWifiP 和 WlanSvc 交互、板上 SdBus、射频收发、与真实 AP 的 WPA2 四次握手及 DHCP/IP 双向流量仍需硬件验证。板上记录应能将同一次扫描得到的 BSSID、连接成功通知、协商的 CCMP 及关联后的上行和下行数据对应起来。
