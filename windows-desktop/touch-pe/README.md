# Mocha 15035 触控 RAM WinPE

## 修订 6 · 临时 PE 与六驱动 TF 桌面固件

**用户先在修订 6 内存 PE 中验证了手指轻点、拖动，再从原 TF 卡启动 Windows 桌面，两个手势也都正常。** [原卡更新与两次实机反馈](<../../build/windows-touch-15035-0.2.1.0-r6/physical-acceptance.json>)。 修订 5 的实机记录为 `stage 20 / rc -16`、`none @00`。修订 6 的 `Touch check R6` 显示固件启动时的 I²C4 状态，供现场确认停点或验证轻点和拖动。Windows 触控驱动为 0.2.1.0。[实机记录](<../../touch/WINDOWS-15035.md#修订-5-实机读数>) · [修订 6 文件大小、SHA-256 与验证](<../../touch/WINDOWS-15035.md#修订-6-文件与验证>)

| 制品 | 下载 | 同次核验 |
| --- | --- | --- |
| 临时 PE | [修订 6 RAM WinPE](<../../build/windows-touch-15035-0.2.1.0-r6/board/mocha-pe-r6.img>) | [最终镜像读回](<../../build/windows-touch-15035-0.2.1.0-r6/board/receipt.json>) · [链接符号](<../../build/windows-touch-15035-0.2.1.0-r6/board/firmware.nm>) |
| Windows WIM | [225,965,372 字节的 R6 WIM](<../../build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim>) | [服务回执及内置 GUI、签包校验](<../../build/windows-touch-15035-0.2.1.0-r6/serviced/service.json>) |
| 外置 TF 固件 | [桌面启动固件](<../../build/windows-touch-15035-0.2.1.0-r6/desktop/mocha-tf-r6.img>) | [桌面回执](<../../build/windows-touch-15035-0.2.1.0-r6/desktop/verification.json>) · [链接符号](<../../build/windows-touch-15035-0.2.1.0-r6/desktop/firmware.nm>) |

在主机 `mocha-uefi` 目录执行。平板进入 Fastboot 后临时从 RAM 启动 PE，Windows 自动加载驱动并打开检查窗口。

~~~sh
fastboot -s YOUR_SERIAL boot build/windows-touch-15035-0.2.1.0-r6/board/mocha-pe-r6.img
~~~

仅在复测或排错时需要拍下包含 `I2C boot`、`Before`、`After` 的完整窗口。若为 `controller ready`，再用手指轻点抬起、拖动抬起并拍下轨迹和计数。现有 TF 可留到桌面复测时使用。[实指验收与屏幕字段](<../../touch/WINDOWS-15035.md#修订-6-内存-winpe-实指测试>) · [已有 TF 桌面的启动和离线更新](<../TF-15035-0.2.1.0.md#从系统卡启动>)

## 修订 5 · 归档

修订 5 的窗口在这台平板上运行约 14 秒时显示 `stage 20 / rc -16`、`none @00`、`EFI polls/new/errors 0/0/0`。Windows 为 `HID started 1/1`、`VHF D0`，35 次轮询、35 次错误、提交 0 份报告。下面两份为当时的成品。[阶段读数及旧版回放](<../../touch/WINDOWS-15035.md#修订-5-实机读数>)

| 制品 | 字节 | SHA-256 | 同次链接与核验 |
| --- | ---: | --- | --- |
| [临时 PE](<../../build/windows-touch-15035-0.2.1.0-r5/board/mocha-pe-r5.img>) | 269516800 | `39d909c0a736588fd4d9fed45c8eb807c4c647d609503694129be10c1634fba0` | [符号](<../../build/windows-touch-15035-0.2.1.0-r5/board/firmware.nm>) · [PE 读回回执](<../../build/windows-touch-15035-0.2.1.0-r5/board/receipt.json>) |
| [外置 TF 桌面固件](<../../build/windows-touch-15035-0.2.1.0-r5/desktop/mocha-tf-r5.img>) | 1320960 | `0b8828e98e451a43e02a8808fcbda6f477837ef1c1ce4acb1ba608b37c3f0e93` | [符号](<../../build/windows-touch-15035-0.2.1.0-r5/desktop/firmware.nm>) · [桌面固件回执](<../../build/windows-touch-15035-0.2.1.0-r5/desktop/verification.json>) |

修订 5 使用已在平板上启动的修订 4 RAM GPT/ESP。发布核验从最终 PE 逐字节比对了 268435456 字节的 GPT 和 225964524 字节的 WIM，另行核对了 BCD、TouchCheck、证书及签名驱动。两种固件的 `_start=0x80a00000` 均对应镜像文件偏移 `0x800`。板级源码清单 SHA-256 为 `74cbb7a356515903c2f9c5a98e42ec3d8d935ad3a7f5036684a22c19c3c9ee56`。[WIM 原件](<../../build/windows-touch-15035-0.2.1.0-r4/serviced/boot-r4.wim>) · [两种镜像的物理界限](<../../build/windows-touch-15035-0.2.1.0-r5/image-bounds.json>)

若持有已冻结的修订 5 源码，可在主机项目目录以新的输出目录复建该历史版本：

~~~sh
export TMPDIR=/var/tmp
out=$(mktemp -d /var/tmp/mocha-touch-r5.XXXXXXXX) || exit 1
/usr/bin/python3 -B windows-desktop/touch-board/build_firmware.py winpe --revision 5 --out "$out/pe-firmware" &&
/usr/bin/python3 -B windows-desktop/touch-pe/board.py --revision 5 --firmware-dir "$out/pe-firmware" --out "$out/board"
/usr/bin/python3 -B windows-desktop/avwifi-board/build_board.py --revision 5 --out "$out/desktop"
~~~

## 修订 4 · 临时 PE 与六驱动 TF 桌面固件

在仓库根目录，将 `SERIAL` 换成实际设备序列号。设备进入 fastboot 后按测试目标执行其中一条命令。

~~~sh
# 从 RAM 启动诊断 PE，封存的 TF 可单独存放
fastboot -s SERIAL boot build/windows-touch-15035-0.2.1.0-r4/board/mocha-pe-r4.img

# 从装好 15035 桌面的测试 TF 副本启动
fastboot -s SERIAL boot build/windows-touch-15035-0.2.1.0-r4/desktop/mocha-tf-r4.img
~~~

| 修订 4 制品 | 字节 | SHA-256 | 同次链接与核验 |
| --- | ---: | --- | --- |
| [临时 PE](<../../build/windows-touch-15035-0.2.1.0-r4/board/mocha-pe-r4.img>) | 269516800 | `12a506b1846a197620ec710b775dd5ff29b0e57ef135abe8e067ebf48938b5d5` | [符号](<../../build/windows-touch-15035-0.2.1.0-r4/board/firmware.nm>) · [最终镜像读回](<../../build/windows-touch-15035-0.2.1.0-r4/board/receipt.json>) |
| [TF 桌面固件](<../../build/windows-touch-15035-0.2.1.0-r4/desktop/mocha-tf-r4.img>) | 1320960 | `735520d7ca4dc7b16d8ff3223607f1c07224a8d287452f6b5bb7addafbe9496d` | [符号](<../../build/windows-touch-15035-0.2.1.0-r4/desktop/firmware.nm>) · [桌面固件回执](<../../build/windows-touch-15035-0.2.1.0-r4/desktop/verification.json>) |

两种镜像的 `_start=0x80a00000` 对应文件偏移 `0x800`，使用同一份 13 项板级、EFI 与解码器源码清单，SHA-256 为 `4267a63fa4039909bdb8b4b121b9b97d2c3bde0d214f26b6b3b63c632878e7d2`。PE 启动后会自动导入证书、加载驱动并打开 TouchCheck，可以直接拍下设备、HID 和 MTSN 状态。桌面固件使用已有 TF 上的 Windows，卡内驱动由桌面更新包安装。

修订 4 WIM 使用 0.2.1.0 签名驱动和新 TouchCheck。ARM 15035 唯一引导索引为 1，镜像大小 225964524 字节。WIM SHA-256 为 `4bdb604bb9d67300bebaa7dca8d97cb829fbc1360a03cd32c3d341b4a61e84b5`，GUI SHA-256 为 `be46dd3bf8d4edac601ed20ea5fb326dc7f6cd1031c9157674936ce37b7546ac`。[原生模型用 WIM](<../../build/windows-touch-15035-0.2.1.0-r4/serviced/boot-r4.wim>) · [服务及读回回执](<../../build/windows-touch-15035-0.2.1.0-r4/serviced/service.json>)

在仓库根目录执行以下命令，可用指定位置的同版 GUI 在独立目录重建 WIM。构建程序会核对 GUI 和完整签名包的 SHA-256。

~~~sh
out=$(mktemp -d /var/tmp/mocha-touch-r4.XXXXXXXX) || exit 1
/usr/bin/python3 -B windows-desktop/touch-pe/service.py --revision 4 --gui touch/check/.build/candidate/TouchCheck.exe --out "$out/serviced"
~~~

要重新组装修订 4 的 PE 或桌面固件，可在同一新目录执行以下命令。PE 打包入口会使用已交付给原生模型的 WIM，先核对整体哈希，再从最终镜像读回核对。

~~~sh
TMPDIR=/var/tmp /usr/bin/python3 -B windows-desktop/touch-board/build_firmware.py winpe --revision 4 --out "$out/pe-firmware" &&
TMPDIR=/var/tmp /usr/bin/python3 -B windows-desktop/touch-pe/board.py --revision 4 --firmware-dir "$out/pe-firmware" --out "$out/board"
TMPDIR=/var/tmp /usr/bin/python3 -B windows-desktop/avwifi-board/build_board.py --revision 4 --out "$out/desktop"
~~~

## 修订 3 · 触控驱动 0.2.1.0

在仓库根目录执行以下命令。第一条核对整包 SHA-256，第二条在已进入 fastboot 的 Mocha 上临时启动。将 `SERIAL` 换成实际序列号，TF 可留在封存处。

~~~sh
printf '%s  %s\n' 5f2999cf57563c2debcf650e80a09a771f67f288e24b94ec0b0d9d358cd92d4a build/windows-touch-15035-0.2.1.0/board/mocha15035-touch-winpe.img | sha256sum --check
fastboot -s SERIAL boot build/windows-touch-15035-0.2.1.0/board/mocha15035-touch-winpe.img
~~~

本版会从内存中的 GPT/ESP 启动 15035 ARM PE，自动初始化、导入本版证书、加载驱动并打开 TouchCheck。观察 MTSN、设备和 HID 状态，再用单指点按、移动、抬起检查输入。需要保存屏上信息时请在重启前拍照。

| 修订 3 制品 | SHA-256 |
| --- | --- |
| [Fastboot 镜像](<../../build/windows-touch-15035-0.2.1.0/board/mocha15035-touch-winpe.img>)，269512704 字节 | `5f2999cf57563c2debcf650e80a09a771f67f288e24b94ec0b0d9d358cd92d4a` |
| [ARM32 15035 引导 WIM](<../../build/windows-touch-15035-0.2.1.0/serviced/boot.wim>)，225964206 字节 | `38757de9536eae4afd39cbe689e3c57eb7fc7f0adfdb32b680a6598c04ea284d` |
| [同次链接符号](<../../build/windows-touch-15035-0.2.1.0/board/firmware.nm>) | `a9d03810c2db2577bbe0da6f010032f73c76637d18ee87912b33d0efaf8a1956` |

EFI `_start=0x80a00000` 对应镜像文件偏移 `0x800`。EFI 和 Windows 保留 MTCH v1（24 字节）、MTDG v1（16 字节），新增只读 MTSN v1（64 字节）。本版签名证书的有效窗口为 2017-02-09 00:00:00 至 2026-12-28 19:34:34 UTC。板级回执记录从最终镜像读回的启动链、WIM 和驱动。参见[板级回执](<../../build/windows-touch-15035-0.2.1.0/board/receipt.json>)和[服务回执](<../../build/windows-touch-15035-0.2.1.0/serviced/service.json>)。

在后续板级开发期间，可从仓库根目录直接复用修订 3 留存的固件前后缀、只读基础 GPT/WIM 和已签发的 0.2.1.0 包，在新目录重新组装。持有修订 3 冻结源码时，也可用 `windows-desktop/touch-board/build_firmware.py winpe --revision 3 --out NEW_DIRECTORY` 独立重建前后缀。每次服务 WIM 和更新 FAT 后，以该次板级回执中的哈希为准。

~~~sh
out=$(mktemp -d /var/tmp/mocha-touch-r3.XXXXXXXX) || exit 1
/usr/bin/python3 -B windows-desktop/touch-pe/service.py --revision 3 --out "$out/serviced" &&
/usr/bin/python3 -B windows-desktop/touch-pe/board.py --revision 3 --serviced "$out/serviced" --out "$out/board"
~~~

## 修订 2 · 归档

归档的[板用镜像](<../../build/windows-touch-15035/board/mocha15035-touch-winpe.img>)、[板级回执](<../../build/windows-touch-15035/board/receipt.json>)和[独立 WIM](<../../build/windows-touch-15035/serviced/boot.wim>)配套使用。

修订 2 的板用 Android 镜像为 **269510656 字节**，SHA-256 为 `25f729a99cec0c7664a823556cd2423a00606046f5518da1fdb207a75870ab9b`。本版 WinPE WIM 为 **225958690 字节**，SHA-256 为 `f6660a6bd94d043af05f8d562fd1fe42e9c05940441d48c503fddefb5380616e`。原生 15035 VM 的首次测试发现，第一版会显示 GUI，但 init、root、pnp 都返回 2，阶段日志只有 `Expected init, root, publisher, driver or pnp`。原因是 cmd.exe 在去掉重定向后保留了参数尾部空白。修订 2 把重定向移到命令前面，帮助程序接受阶段名两侧的空格或 Tab，并拒绝多余参数。每次构建会执行实际 ARMNT 帮助程序，对 18 个合法命令和 10 个错误命令检查分派结果。板级回执的 `revision` 为 `2`。

## 在板上临时启动

在主机的 mocha-uefi 目录执行第一条命令，比对回执里的 image_sha256。设备已处于 fastboot 时，用实际序列号替换 SERIAL，执行第二条命令。整个启动从下载到 RAM 的 Android 镜像进行。

~~~sh
sha256sum build/windows-touch-15035/board/mocha15035-touch-winpe.img
fastboot -s SERIAL boot build/windows-touch-15035/board/mocha15035-touch-winpe.img
~~~

固件从内存中的 256 MiB GPT/ESP 启动 Windows Boot Manager。BCD 的默认加载项从同一 ESP 的 SDI 和 WIM 建立 X:。启动脚本确认当前系统为 X: 上的 WinPE，依次运行 Wpeinit、把本地开发公钥加入此会话的 Root 和 TrustedPublisher、对签名 INF 执行一次 DrvLoad，并查询真实 ACPI 实例及其后代。每一步有单独时限。安装和 PnP 失败也进入 TouchCheck。证书有效窗口是 **2017-02-09 00:00:00 至 2026-12-28 09:41:57 UTC**，每阶段日志开头记录读取到的客体 UTC。

在 TouchCheck 的测试区单指点按并抬起，再单指滑动并抬起。记录屏幕上的计数、轨迹、MTDG 状态、阶段及 result。关闭窗口可回到诊断控制台。X: 状态在重启时消失，取证请在本次会话内看屏或拍照。

~~~bat
type X:\MochaTouch\Logs\SESSION.TXT
type X:\MochaTouch\Logs\driver.txt
type X:\MochaTouch\Logs\pnp.txt
type X:\MochaTouch\Logs\MochaTouchCheck.log
~~~

- SESSION.TXT 列出各阶段的退出码。124 表示达到该子进程时限。初始化 60 秒、两个证书阶段各 20 秒、DrvLoad 45 秒、PnP 18 秒，各有最多 1 秒结束等待。
- root.txt、publisher.txt、driver.txt 和可用时保存的 setupapi.dev.log 提供证书及驱动安装详情。证书导入失败时记录跳过 DrvLoad，仍收集 PnP 和界面日志。
- pnp.txt 的每一行包含实例、服务、Configuration Manager 状态位及问题码。PNP_RESULT 10 表示找不到 ACPI 来源，11 表示来源服务未正常启动，12 表示未见已启动的后代 HID，13 表示枚举失败。0 表示来源、服务和后代 HID 均已启动。触摸输入本身由 TouchCheck 的 PT_TOUCH 按下、移动、抬起及实际轨迹验证。
- 运行目录为 X:\MochaTouch，TEMP 和 TMP 指向 X:\MochaTouch\Logs。再次执行 START.CMD 时保留已有会话，只重新打开 GUI。GUI 的诊断日志以其自身打开策略为准。

## 在普通文件上重建

在 mocha-uefi 根目录运行。构建输入固定为已知 .10 Android 镜像、已发布的 board WinPE 固件、本地 ARM32 15035 签包和最终 TouchCheck。三个 --out 都是**新的目录**。准备阶段以只读方式打开原文件，打包只改写工作副本。

~~~sh
python3 -B windows-desktop/touch-pe/media.py --out /var/tmp/mocha-touch-build/base
python3 -B windows-desktop/touch-pe/service.py --wim /var/tmp/mocha-touch-build/base/base.wim --out /var/tmp/mocha-touch-build/serviced
python3 -B windows-desktop/touch-pe/board.py --base-disk /var/tmp/mocha-touch-build/base/base.gpt --base-wim /var/tmp/mocha-touch-build/base/base.wim --serviced /var/tmp/mocha-touch-build/serviced --out /var/tmp/mocha-touch-build/board
~~~

完整 GPT 普通文件可交给固件组的 [pack_winpe.py](../touch-board/pack_winpe.py)。board.py 使用同一打包函数并重新打开成品，核对前后固件字节、板级 DSDT、DTB、GPT 双副本及 FAT 启动文件，再从成品抽取 WIM，校验微软组件、签包文件、GUI、启动脚本与引导索引。旧 .10 源镜像的哈希在准备和最终读回时分别比对。每次重新服务 WIM 时压缩容器及 FAT 元数据可能携带不同的创建时间，应使用对应构建的回执。
