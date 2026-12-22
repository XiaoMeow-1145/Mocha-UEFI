# 在同一次 Mocha RAM 启动中读取 EFI 副核服务和 Windows 音频通道

这个独立候选在 U-Boot 校验了 RAM ESP 中的 Windows 启动程序之后，用当前 EFI SystemTable 查询图形输出协议（GOP）与 PI MP Services。结果在屏幕上停留约 15 秒，随后进入 Windows ARM32 15035。Windows 使用上一版音频通道候选的整个 256 MiB RAM 盘和签名声卡驱动。板级 ACPI 只发布 CPU0。[RAM 镜像](<../../build/windows-triad-r7/ram-passive-cpu-mp-channel-1/mocha-triad-passive-cpu-mp-channel-1.img>) · [构建和完整读回记录](<../../build/windows-triad-r7/ram-passive-cpu-mp-channel-1/verification.json>)

整镜像共 269,520,896 字节，SHA-256 为 `07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b`。

## 现场结果

**12 月 7 日 21:28。** 原 TF 卡取出后，Mocha 以这份镜像临时 RAM 启动。照片中，U-Boot 在 ExitBootServices 前查得 GOP（`0x00000000`，`interface=present`），MP Services 返回 `0x8000000e`（`EFI_NOT_FOUND`）。`end result=mp_not_found` 和外层 `query rc=8000000e` 一致。查询止于协议查找，未读取处理器数量或逐核信息。[照片转录](<../2026-12-07-passive-cpu-mp-channel-efi.json#L20>) · [12 月 7 日启动回执](<../2026-12-07-passive-cpu-mp-channel-boot.json>)

**12 月 5 日 23:22。** 同一散列的镜像在另一次 RAM 启动中进入 Windows。板载扬声器端点的公共状态和注册表 DWORD 都是 4，EventLog 正在运行，音频通道已启用。RAM 上的日志文件缺失（错误 2），按名称查询通道遇到错误 50，退出 21。**4 Details → 8** 的结果已记录。[12 月 5 日启动回执](<../2026-12-05-passive-cpu-mp-channel-boot.json>) · [Windows 照片转录](<../2026-12-05-passive-cpu-mp-channel-history.json>)

## 采集步骤（复现参考）

1. 在原 TF 卡已取出的 Mocha 上临时启动此镜像。看到 **Mocha R7 | CPU firmware inventory before Windows** 时拍第一张。尽量让 `locate name=GOP`、`locate name=MP`、`end result=` 和最下面的 `Mocha R7 | query rc=` 同框。如果 MP 返回处理器信息，把 `count`、`info` 或 `summary` 行一并拍入。
2. 等 Windows 菜单出现，按 **4**、回车，再按 **8**、回车。拍下 `source=LOCAL_CHANNEL Audio/Operational`、EventLog 状态、`event65=` 和原生退出码。日志较长时可用主菜单 **7** 打开本次 RAM 会话的记录。[音频菜单和退出码](<../audio-channel-field/README.md>)

| 启动前照片中的结果 | 这次观测能够回答的问题 |
| --- | --- |
| GOP 返回 0 且接口存在，MP 返回 `0x8000000e`，末行为 `mp_not_found` | U-Boot 的现行协议列表能返回图形接口，此时查找 MP Services 得到 EFI_NOT_FOUND。前级固件的能力和各副核的物理状态仍待确认。 |
| MP 返回 0 且接口存在，有总数、启用数和逐核信息 | 可以记录该服务报告的 handle、处理器 ID、BSP、启用和健康标志。四核调度的验收仍需 Windows 在 CPU0–3 上各自完成绑定运算。 |
| GOP 对照失败、查询报错或照片只有开头 | 保留两种协议的原始状态与末行。若只有开头，这次记录只覆盖已显示的部分。 |

`r6_binding=none` 是复用的查询程序的固定标记。现场版本通过本次临时传输的整镜像哈希和外层 `Mocha R7` 标题关联。GOP 在这里用于检查 EFI 协议查找，GK20A 的硬件绘制仍需 Windows 驱动与像素读回。[原查询及输出格式](<../../cpu-r6/efi-mp-query/README.md>) · [已记录的 GPU 节点](<../2026-12-05-passive-state-origin-gpu.json>)

## 照片中的 `CPU is in NS mode`

[12 月 7 日的 EFI 照片转录](<../2026-12-07-passive-cpu-mp-channel-efi.json>)用当天的启动回执关联到传输的镜像。12 月 5 日也传过相同字节，但启动回执不同；检查器拒绝用那次记录解释这张照片。

在该镜像中，U-Boot 读取内存控制器的 `MC_SECURITY_CFG0`，只检查最低位。主机执行原始指令时，三组相邻读数的结果一致：最低位为 1 才打印这行字，为 0 则不打印。照片没有给出寄存器的完整值，诊断也没有读取核编号或逐核状态。因此，这行字不能证明 CPU1–3 已上电、进入停车页或交给 Windows。

[六组模拟读数和结果](<ns-mode.json>) · [复核程序](<ns_mode.py>)。从工程根目录运行：

~~~sh
/usr/bin/python3 -B triad-r7/cpu-mp-field/ns_mode.py --verify
~~~

## EFI 报四核时，Windows 启动程序收到什么表？

这份被动固件先发布 ACPI 表，再查询 EFI MP Services。即使模拟服务报告四核全部启用，在 Windows 分派入口读取的 MADT 也只有一个启用的 CPU 接口（UID 0）。EFI 查询报告不能代替副核交接，更不能作为 Windows 四核调度的验收。

[主机复核程序](<publish_query.py>)在同一个 ARM 模拟实例中执行留存镜像里的建表、配置表注册和查询指令。从 EFI 系统表沿 RSDP、RSDT 和 XSDT 读取 MADT，共读三次：建表返回时、查询刚开始时、到达 Windows 分派入口时。以下四组的 MADT 均为 144 字节，SHA-256 为 `0fee1b37d823d2b66321bbf59129d49cf68d3a3a2b1d448d69684d4cb0fbc6df`；整个 ACPI 页和 CPU0 停车页在三个位置也逐字节相同。

| 模拟的 EFI 服务 | 查询结果 | 分派前的启用 CPU 接口 |
| --- | --- | --- |
| 仅 GOP，没有 MP Services | `EFI_NOT_FOUND`，没有调用逐核方法 | CPU0 |
| MP 服务返回 3 核、2 核启用 | 查询完成，读到 3 条处理器记录 | CPU0 |
| MP 服务存在，读取数量失败 | `EFI_DEVICE_ERROR`，没有逐核记录 | CPU0 |
| MP 服务返回 4 核、4 核启用 | 查询完成，读到 4 条处理器记录 | CPU0 |

另一个对照保留四核服务，只改变模拟的芯片 ID。建表函数返回 `EFI_UNSUPPORTED`（`0x80000003`），表页和停车页均未分配；启动流程止于 `SDMMC3 ACPI`，未进行 EFI 查询或 Windows 分派。

[完整对照结果](<publish-query.json>)记录了每次查询的实际输出。被模拟的是板级资源、协议响应、分配和 RAM 加载服务；没有运行副核或 Windows。12 月 7 日的[现场照片转录](<../2026-12-07-passive-cpu-mp-channel-efi.json>)只对应第一行的查询文字，并未读回 MADT。

从工程根目录复验：

~~~sh
/usr/bin/python3 -B triad-r7/cpu-mp-field/publish_query.py --verify
~~~

## CPU0 停车页是否真的保留？

在 12 月 7 日传输的镜像上执行[停车页回放](<parking_reservation.py>)，让固件的页分配器自己选地址。到达 Windows 启动分派入口后，从 EFI 系统表找到 ACPI 根表，再把 MADT 中 CPU0 的停车地址与同一实例的 EFI 内存描述符对照。这里用的是模拟内存池，不是平板的物理内存图。

| 可用页数 | ACPI 表页 | MADT 指向的 CPU0 停车页 |
| --- | --- | --- |
| 8 | `0xa2007000`，ACPI 可回收内存（类型 9） | `0xa2006000`，保留内存（类型 0） |
| 2 | `0xa2401000`，同上 | `0xa2400000`，同上 |
| 1 | 曾分配 `0xa2400000`，随后释放 | 分配失败，未注册 ACPI 表 |

在两组成功对照中，按原地址重新申请表页或停车页，四次均返回 `EFI_NOT_FOUND`，内存图未变。单页对照在 `SDMMC3 ACPI` 返回 `EFI_OUT_OF_RESOURCES`（`0x80000009`），没有进入 EFI 查询或 Windows 分派。另从停止点调用同一分配器，刚释放的页可以按原地址申请为 `LoaderData`；再次申请被拒绝，释放后又回到普通内存（类型 7）。这些复申请是主机检查，不是 Windows 的调用。

[完整记录](<parking-reservation.json>)保留了内存描述符、分配返回值和回滚结果。这里只验证 CPU0 表项对应的 4 KiB 页在分派前受到保留。回放没有执行 `ExitBootServices` 或 Windows，也没有观测 CPU1 至 CPU3 进入停车页。

从工程根目录复验：

~~~sh
/usr/bin/python3 -B triad-r7/cpu-mp-field/parking_reservation.py --verify
~~~

## 退出 EFI 启动服务后，CPU0 停车页还在吗？

在两组主机回放中，`ExitBootServices` 返回成功后，固件公布的 CPU0 停车页仍为保留内存（类型 0），内容未变；ACPI 表页也未变。两个地址来自模拟内存池，不是现场读回的物理地址。[回放程序](<exit_reservation.py>) · [两组完整记录](<exit-reservation.json>)。

| 模拟内存池 | CPU0 停车地址 | 过期密钥 | 随后使用的有效密钥 |
| --- | --- | --- | --- |
| 8 页 | `0xa2006000` | 3，返回 `EFI_INVALID_PARAMETER` | 5，退出成功 |
| 2 页 | `0xa2400000` | 1，返回 `EFI_INVALID_PARAMETER` | 3，退出成功 |

8 页对照中，模拟调用方申请再释放一页普通内存。描述符恢复为原来的字节，但密钥依次为 3、4、5。用旧密钥退出时，固件没有触发退出回调，启动服务仍可查询内存图；换用当前密钥后，固件清除了系统表里的启动服务指针。此后检查器只读模拟内存，从描述符链表和 ACPI 根表核对页类型、MADT 和停车页，没有再调用启动服务。

回放执行的是留存镜像的退出和事件分派指令；应用调用、计时器回调体及设备停机等外部操作由模型提供。它没有运行 Windows 或副核。MADT 仍只有 CPU0；证明 CPU1 至 CPU3 完成交接，需要把各核实际进入的停车页与 Windows 收到的表项对应起来，最终还须在真机上分别完成绑定负载。

从工程根目录复验：

~~~sh
/usr/bin/python3 -B -W error triad-r7/cpu-mp-field/exit_reservation.py --verify
~~~

## 主机复核

成品的固件范围内仅找到一处 MP Services GUID，查询程序把它交给 `LocateProtocol`。若返回接口，程序调用读数量、读处理器信息和查询当前处理器这三项方法。GOP 有独立的协议注册调用。板级副核初始化钩子直接返回 0，成功退出 EFI Boot Services 时本地系统表指针被清空。前级安全监控程序和副核交接仍需独立证据。[成品指令核对](<observer-role.json>) · [静态复核程序](<observer_role.py>)

构建器先重现上一版 CPU 型号固件，再把同一份只读查询源编入板级启动代码。包装函数通过 U-Boot 的 `EFI_CALL` 在两种调用环境间切换。它在输出后同步显示并等待 15 秒，将已校验的原 Windows 句柄交还启动流程。查询仅使用 LocateProtocol、GetNumberOfProcessors、WhoAmI 和 GetProcessorInfo，以及 EFI 控制台文本输出。[构建器](<build.py>) · [包装函数](<observe.h>) · [查询实现](<../../cpu-r6/efi-mp-query/query.c>)

协议回放从成品提取可执行代码和 EFI 表。在构造的协议列表上执行链接后的安装、查找、查询和文本格式化，记录实际调用和进入原 Windows 分派点时的句柄。启动路径对照在父镜像与候选的正常入口上运行相同的介质归属、加载和缓存故障，再从新镜像中提取 Windows 启动文件、WIM、音频读取器和声卡驱动。回放中的服务、计时和设备响应由主机提供。平板的 EFI 协议结果须以启动时的屏幕为准。[协议回放](<replay.py>) · [启动路径对照](<route.py>)

八种协议场景均在显示同步后请求 15 秒等待，并把同一 RAM 句柄交给 Windows。十五组父镜像与候选对照共运行 30 次，十二种启动前置错误在两者上均停在原有阶段。两个可重建固件对象报告了不同的枚举大小编译属性。跨对象的查询入口只传指针并返回 32 位 EFI_STATUS，ARM ABI 的大小和偏移已在编译时校验。[协议回放结果](<replay.json>) · [启动对照与 Windows 文件读回](<route.json>)

在 Mocha 工程根目录执行下列命令可复核构建、协议回放和启动路径。

~~~sh
/usr/bin/python3 -B triad-r7/cpu-mp-field/observer_role.py --verify
/usr/bin/python3 -B triad-r7/cpu-mp-field/build.py --verify
/usr/bin/python3 -B triad-r7/cpu-mp-field/replay.py --verify triad-r7/cpu-mp-field/replay.json
set -o pipefail
/usr/bin/python3 -B triad-r7/cpu-mp-field/route.py | cmp - triad-r7/cpu-mp-field/route.json
~~~
