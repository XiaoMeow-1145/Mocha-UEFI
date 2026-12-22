# Mocha R6：EBS 前的公开 MP Services 只读查询

**结论：已验证查询程序，不是已验证 R6 提供 MP 服务。** [既有平台契约](../platform-contract/README.md)在两份已验收的 R6 成品中找到了 GOP 注册路径，未找到 PI MP Services 实现或与同一启动会话匹配的 AP 交接记录。静态负结果不是一次 `EFI_NOT_FOUND`。本目录既未加载这些成品，也没有 R6 真机或前级的运行时观测。

[独立开发用 EFI 应用](mp-query.dev.efi)是 3,584 字节的未签名 PE32 ARM/Thumb，SHA-256 为 `26c20a4268090587b77fb6decb23f44f0b09d712288decce1a2e924b24ba70de`。[机器报告](report.json)核对了两次干净重建与交付字节相同，并执行了 45 个合成场景 × 2 个装载地址，共 90 次；禁止方法调用 0 次。这不是 R6 固件、TF 介质、可替换的启动文件或发布指示。

## 查询及判读

[入口与查询](query.c)只接受 EFI loader 提供的 SystemTable。前提是 BSP 上正常进入的 EFI application，且尚未 ExitBootServices；空表、短表、签名或必要槽位无效时早退，不尝试恢复指针。签名/长度仅防常见坏输入，不鉴别固件身份，也不能验证任意非空指针。程序既不接收也不读取任何外部镜像摘要，每次开始输出都标记 `r6_binding=none`。

1. `LocateProtocol(GOP, NULL, &iface)` 是正对照，记录原始 EFI_STATUS 和接口是否非空，不解引用 GOP、读帧缓冲或更改显示模式。再独立查询 MP；GOP 对照失败不伪造 MP 结果。MP 未找到、其他错误、成功却返回空接口分别记录。失败的 OUT 参数一律视为未知。
2. MP 成功且非空时，`GetNumberOfProcessors` 返回总数和启用数（均含 BSP）。若不满足 `1 ≤ enabled ≤ total` 就停止，不用未知计数枚举。然后在当前调用核上执行一次可用的 `WhoAmI`；这是处理器 **handle**，既不是硬件 ID、也不是 AP 已经执行的见证。该方法不可用/失败不会掩盖可读取的其他信息。
3. 顺序对 `0 ≤ handle < min(total, 16)` 调用 `GetProcessorInfo`，每个最多一次；16 是诊断预算，不是 R6 核数。按普通 handle 查询，不设置扩展拓扑位。成功行输出完整的 64 位 ProcessorId、原始 StatusFlag、BSP/enabled/healthy 三位及 Package/Core/Thread；失败行只记 handle 与状态，继续下一行。超过预算保留原始计数并标明截断，不把前缀当全量。
4. 交叉核对重复 ID、保留状态位、BSP 唯一且启用、已读启用数能否与总数自洽、WhoAmI 的范围及对应 BSP 标志。计数和逐行信息是不同瞬间的查询，矛盾表示样本不一致，不诊断其原因。合法 disabled 或 unhealthy AP 可以出现在完整记录中，`complete` 不等于“全部健康/运行”。

唯一的显示副作用是 `ConOut->OutputString`：每次发送单行 UTF-16LE（CRLF）；没有控制台或打印失败时早退，不借磁盘补日志。开始、逐方法原始状态和 `end result=… rc=…` 共同构成记录，只有前缀不是完成。完整、部分、不一致、找不到协议等结果分开；协议返回了意外警告时保留原始非零值，不将输出作为有效数据，若须在此结束则用有错误位的诊断返回值。除程序自身栈和通过公开接口输出至控制台外，无目标存储写入。未使用变量、文件、块设备、网络、GOP 方法、私有地址、MMIO、SMC/PSCI、AP 分派或状态切换，也不调用 EBS。

## ABI 和工件

[ABI 定义及目标编译时断言](efi_abi.h)对照固定的 EDK II edk2-stable202411：[AArch32 类型](https://github.com/tianocore/edk2/blob/edk2-stable202411/MdePkg/Include/Arm/ProcessorBind.h)、[EFI 表/LocateProtocol](https://github.com/tianocore/edk2/blob/edk2-stable202411/MdePkg/Include/Uefi/UefiSpec.h)、[GOP GUID](https://github.com/tianocore/edk2/blob/edk2-stable202411/MdePkg/Include/Protocol/GraphicsOutput.h)、[文本输出协议](https://github.com/tianocore/edk2/blob/edk2-stable202411/MdePkg/Include/Protocol/SimpleTextOut.h)、[PI MP Services](https://github.com/tianocore/edk2/blob/edk2-stable202411/MdePkg/Include/Protocol/MpService.h)。编译使用 little-endian ARMv7-A Thumb-2、基础 AAPCS（软浮点参数、保留 r9），UINTN/EFI_STATUS 为 32 位、CHAR16 为 16 位。此处不复制整个固件头文件：未使用的方法仅占位，无可调用类型。

| 公共对象 | AArch32 布局/标识 |
|---|---|
| SystemTable / BootServices | ConOut 在 44，BootServices 在 60；BootServices.LocateProtocol 在 172（0xac）。均为表内字节偏移，不是设备地址。 |
| GOP / MP GUID | `9042a9de-23dc-4a38-96fb-7aded080516a` / `3fdda605-a76e-4f46-ad29-12f4531b3d08`。 |
| MP vtable | GetNumberOfProcessors / GetProcessorInfo / WhoAmI 在 0 / 4 / 24。中间四个会改变 AP 状态的槽只有占位。 |
| EFI_PROCESSOR_INFORMATION | 长度 48、对齐 8；ProcessorId / StatusFlag / Location / ExtendedInformation 在 0 / 8 / 12 / 24。不要求提供方填写扩展字段，不解释其内容。 |

[构建脚本](build.py)、[Thumb 入口](entry.S)和[链接脚本](image.ld)从交叉编译的 ELF 指令生成 EFI application（machine 0x01c2、subsystem 10、零导入）。只有入口跳转字有一个真实的 PE HIGHLOW 重定位；其余引用必须是允许的 PC 相对类型。没有依赖 R6 链接地址或运行时库。

## 离线复现

在本目录从 Bash 执行。需要 Python ≥3.10、AArch32 GNU GCC/binutils、Python 包 pefile / unicorn。此记录环境为 GCC 13.3.0、GNU ld 2.42、Python 3.12.3、pefile 2023.2.7、Unicorn 2.1.4；相同版本和字节才能逐字节复核整份报告。脚本优先使用项目缓存的交叉工具，也可用环境变量 `CROSS_COMPILE` 指定已安装工具前缀。无需联网、根权限、QEMU/VM 或真实启动介质。

```sh
set -o pipefail
python3 -B verify.py | cmp - report.json
```

上式不替换交付物：只在本目录下新建临时构建目录，完成后清理。它重编译两次、对比现有 EFI 文件，使用独立 PE 解析器实际装载**同一组交付字节**并应用重定位，再检查控制台输出、EFI 返回码和调用顺序。更换源码后重建本目录内的开发副本可执行 `python3 -B build.py`；有意更新证据时才运行 `python3 -B verify.py --record`。

| 代表性合成输入 | 实测结果 |
|---|---|
| [GOP 成功，MP 未找到](report.json#L170) | 只发生两次 LocateProtocol，无 MP 方法调用，`mp_not_found`。 |
| [BSP 在 handle 2，含 disabled / unhealthy AP](report.json#L116) | 4 个处理器、3 个启用，WhoAmI 与 handle 2 对上，完整但不代表全部启用。 |
| [两个 handle 返回错误](report.json#L427) | 保留成功行，失败行没有遗留 ID/flags，后续 handle 继续读取，`partial`。 |
| [部分可读但计数已不可能](report.json#L457) / [调用核不是所报 BSP](report.json#L657) | 保留原始记录并标为 `inconsistent`，不自行修正。 |
| [计数为 UINTN_MAX](report.json#L975) | 仅发出 16 次 GetProcessorInfo，报告原计数和截断，没有按固件数值分配内存。 |

[测试夹具](harness.py)在 Unicorn 中只映射合成表、RX 服务桩、开发应用和有界栈；未使用服务槽是陷阱，GOP 指针指向未映射区域。它检查协议 This、传参/缓冲对齐、返回时栈与被调用者保存寄存器；错误时故意污染 OUT 参数。每次执行有 350,000 条指令上限。[测试与报告生成器](verify.py)还覆盖短表/空槽、警告、无控制台、打印中断、错误计数、无 WhoAmI、重复 ID/BSP 和部分信息。**模拟只验证应用如何消费接口，不验证任何提供方确实存在或按约返回，不验证实际固件加载器。**

## 证据边界

真实会话要改变平台结论，必须独立留存同一次已授权 R6 启动、可核实的前级和 R6 制品身份以及完整的 EBS 前实录。离线附带的散列、外部摘要、旧 GOP 记录或上述模拟控制台都不能绑定实际执行中的映像；报告的两个运行时观测/绑定字段均为 null。即使未来有完整实录，其结论也限于该时刻能查询 MP，不推出 AP 已启动、Windows 接管、多核停车协议可用或 EBS 后可调用。本次未接触旧 VM、真机或 TF，未改 R6 启动介质或全局文档。
