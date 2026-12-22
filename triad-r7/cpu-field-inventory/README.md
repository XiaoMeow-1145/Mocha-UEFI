# Mocha 现场固件的 SMBIOS 处理器记录

两次 Windows ARM32 15035 真机启动都报告一个活动逻辑处理器和一个启用的 GICC，CPU0 的绑定运算通过。对这两份镜像和菜单 9 镜像的固件做离线回放，生成的 SMBIOS Type 4 处理器记录没有填写型号和核数，处理器插槽的 populated 位也是 0。因此即使某个工具从 SMBIOS 显示插槽为空，这台机器已有 CPU0 执行 Windows 任务的独立证据。[第一次真机记录](<../2026-12-02-passive-pe1-run2.json>) · [五项菜单真机记录](<../2026-12-03-passive-audio-trace.json#L15>) · [固件回放记录](<receipt.json>)

## 三份镜像的固件字节

检查器对两份已上板镜像和一份菜单 9 候选分别计算整文件 SHA-256，再按同一份链接映射提取 RAM 磁盘前后的固件。三份的链接代码、数据和追加的设备树逐字节相同。回放调用链接后的最后阶段表生成函数，再调用 EFI 注册函数，记录实际填好的七条 SMBIOS 结构和送到安装接口的 GUID、地址。分配器、未设置序列号的环境和 EFI 安装接口由宿主模拟。硬件上实际生成的 SMBIOS 页面仍待直接观测。[检查器](<check.py>) · [已归档固件链接映射](<../../build/windows-triad-r7/passive-board/firmware.nm>) · [EFI 生成与注册代码](<../../build/u-boot-src/lib/efi_loader/efi_smbios.c#L31>)

| 回放时传入的设备树 | Type 1 系统型号 | Type 4 处理器记录 |
| --- | --- | --- |
| 镜像原件，CPU 编号 0–3 | Xiaomi Mi Pad A0101 | 50 字节，Family 为 Unknown，ID 全零，型号未填写 |
| 临时副本，仅保留 CPU0 | Xiaomi Mi Pad A0101 | 与原件逐字节相同 |
| 同一单核副本，再改根节点的型号 | Mocha inventory control | 与原件逐字节相同 |

前两次连同字符串在内的整组结构均为 246 字节，SHA-256 为 `850eee8a849e3925c0938ee2f54cabe2bd94563dccbfbe1fb916c3d3b0a412a3`。第三次系统型号随设备树变化。Type 4 中的核心数、启用核心数、线程数及扩展字段在三次回放中均为零。已归档配置启用 SMBIOS 生成，关闭详细表、CPU 和 SYSINFO 选项。该版本表生成器在详细表选项开启时才给核数字段赋值。[三次结果](<receipt.json#L14>) · [处理器记录生成代码](<../../build/u-boot-src/lib/smbios.c#L672>) · [字段定义](<../../build/u-boot-src/include/smbios.h#L175>)

另用 dmidecode 读取同一份结构，只把临时文件中入口点的地址改为文件偏移并重算入口点校验和。它显示 `Status: Unpopulated`，省略三个未填的计数字段。在一次性对照中设置插槽状态和三个计数，它读出 `Populated, Enabled`、4 个核心、3 个启用核心和 8 个线程。另两次注入分别模拟缺少已生成表和 EFI 无法登记内存，两次均未调用配置表安装接口。这些数值和失败条件只用于检查解码和注册行为。[独立解码与注册对照](<receipt.json>)

## 复测

在 Mocha 项目根目录运行以下命令。它读取已有镜像，使用系统 Python、Unicorn、dmidecode 和项目内的设备树工具，临时副本随检查结束清理。

~~~sh
/usr/bin/python3 -B triad-r7/cpu-field-inventory/check.py --verify
~~~

Windows 四核验收仍要求在同一次真机启动中，让 CPU0–3 各自完成绑定负载。现有两份真机记录都只覆盖 CPU0；副核启动和交给 Windows 的实机回执仍缺失。[调度检查的判据](<../cpu-affinity/README.md#isolated-candidate>) · [启动链调查](<../cpu-owner-audit/README.md>)
