# Windows 15035 ARM32 音频与 WLAN 组合包

发布目录为 build/windows-avwifi-15035/package。原版 install.wim 索引 1 的 Enterprise 是联合测试目标。TARGET-15035.json 记录三个原版索引各自的文件、ARMNT 导出、SYSTEM 服务、svchost 分组与 SOFTWARE 注册。INTEGRATION.json 记录当时已有的板级 SSDT、Windows 驱动/对象与原版 Enterprise 的对应关系。SIMULATION.json 是隔离打包验收记录。客体内运行的命令见 GUEST.md。

## 复验实际组件

从工程根目录运行。签发使用隔离的临时 Wine 前缀。共享机械盘或高 I/O 负载下，可将 TMPDIR 指向有约 2 GiB 空闲且允许执行的临时文件系统，结束后自动回收。第一条只读检查原版 install.wim 和 boot.wim 的固定 SHA-256，再逐索引临时读取 SYSTEM/SOFTWARE 与选定 DLL/驱动。第二条读取已编译的 SDMMC1、音频对象和现有 AML，并从 Enterprise 读出真实导入提供者。若相应 SYS 已落盘，一并核查音频、FN_2 传输驱动和 FN_1 网络驱动。运行过程无需管理员权限。

~~~sh
/usr/bin/python3 -B windows-desktop/avwifi-package/inspect_15035.py --output build/windows-avwifi-15035/package/TARGET-15035.json
/usr/bin/python3 -B windows-desktop/avwifi-package/integration.py
xvfb-run -a /usr/bin/python3 -B windows-desktop/avwifi-package/simulate.py
~~~

模拟验收使用临时目录、原版 15035 已签名的微软打印驱动、已有的无签名 ARMNT 测试样本及合成嵌套依赖。它验证原签名、同标签复核、不同发布密钥、替换 INF/依赖、缺文件、架构错误、同一 SDIO 功能争用等。模拟用驱动不会进入板用发布目录。

## 接收新的输入目录

为每个可安装的驱动包建立一个独立目录，保留 INF、SYS、固件、DLL、校准文件等原始相对目录。已有厂商 CAT 一起交付。每个文件归属于最近的含 INF 目录。上级容器只负责组织多个包。一个目录可有多份 INF，共享或分别指定 CAT。若有先后依赖，用重复的 --package 按顺序列出所有 INF 目录。示例中的路径可替换。

~~~text
incoming/
  sdmmc1-host/  mochawifi.inf, mochawifi.sys
  audio/        MochaAud.inf, MochaAud.sys, 该包的依赖
  wlan/         厂商 INF, 原 CAT, SYS, 相对目录下的固件或其他依赖
~~~

~~~sh
xvfb-run -a /usr/bin/python3 -B windows-desktop/avwifi-package/package.py pack incoming --release board-r1 --package sdmmc1-host --package audio --package wlan
/usr/bin/python3 -B windows-desktop/avwifi-package/package.py verify build/windows-avwifi-15035/package/releases/board-r1/Mocha-AVWiFi-15035-ARM32.zip --sha256 <独立交付的整包摘要> --input incoming --package sdmmc1-host --package audio --package wlan
~~~

发布包含 ZIP、SHA256SUMS，以及有本地签名内容时该次独立的公开 DER 证书。ZIP 内 RELEASE.json 载有安装顺序、INF 模型/硬件 ID、服务、接口、Include/Needs、输入和输出散列、CAT 成员和原签名者、原厂 MakeCat 摘要及叶证书指纹。复制或放入某驱动包目录的固件只作为既有依赖处理。MochaSdio 在 BCM4354 的 FN_2 上提供数据传输，MochaWlan 在同卡的 FN_1 上注册网卡。板用四包按照 host、audio、FN_2、FN_1 排序。清单逐个记录绑定 ID，发布器会拒绝两个 INF 争用同一 SDIO 功能，或把 FN_1 排在其 FN_2 传输驱动之前。板用三个确定输入可由 `board_release.py --release LABEL --host-sha256 H --audio-sha256 A --f2-sha256 F2` 捕获并签名。完整发布另选 LABEL 并传 `--f1-sha256 F1`。若同时传 `--backend-sha256 SHA256`，发行器还会核对本地后端库、库产生方与 F1 链接方的构建清单，在 ZIP 旁生成 VERIFICATION.json，记录每个 INF/SYS/CAT 输入输出摘要和目标导入数。提供 `--f1-map-sha256` 或 `--f1-inf-sha256` 时，还会核对 F1 的链接 MAP、Unicode INF、DriverVer 和构建记录，并保存这些字段。可把原厂有签名的网卡目录及其散列作为 `--net-dir DIR --net-sha256 HASH` 传入。

无已签 CAT 的包在副本上按需补上 CatalogFile.NTarm。已带原始签名的 SYS 保留内嵌签名，其余本地 ARMNT SYS 签入该发布的新叶；原始 WDK 10.0.17763 MakeCat 对最终成员生成目录，再使用该叶签 CAT。已签厂商包验证 CTL 签名及所需成员后逐字节保留，原 CAT 解析、签名或成员不匹配会停止发布。原厂链与撤销策略在实际客体执行。所有证书私钥仅驻留内存，Wine 前缀和临时工作目录在退出时回收。固定发布标签加同一输入会重验已发行 ZIP；输入或安装顺序变化需要新标签。

Linux 使用普通用户的现有原厂工具缓存和项目 Python 依赖，源码入口复用 touch/package 与 windows-desktop/sdmmc3-driver。签发过程中无需修改主机证书仓、BCD、原始 WIM 或任何板级固件。
