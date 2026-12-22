# 声卡驱动诊断版（未签名构建，2026-12-22）

状态：**只在主机上编译和回放。没有签名，没有装到卡上，没有被 Windows 加载过。**

## 为什么做

【真机，机主口述】换上 `audio-boot-start` 的驱动后：设备开机即正常，音量图标红叉消失，但音量调到最大、贴近两侧喇叭都听不到声音
（`../2026-12-22-audio-boot-start-field.json`）。驱动没有任何输出，无法知道播放启动走到了哪一步。

## 改了什么

`diag.patch`（8c68144db9f65f995997113b8656e586d01d7c8586a9604d5a5635252598c84d），叠加在 buffer-latch 和 boot-start 两个补丁之上。**只加记录，不改任何判断、不改音量上限（寄存器 6 的 `0x60`，源码注释为 −48 dB）。**

- `TRY_IO` 失败时记下第一处失败的文件号和行号。
- `Expect`/`Wait16` 比较不符时记下芯片地址、寄存器、读到的值、掩码、期望值（只记第一处）。
- `MochaBoardState` 的 RUN 序列记步骤号（1–10），进度检查记字节数和时间间隔。
- RUN 序列结束时（成功或失败、总线还持有时）只读地抓一份快照：编解码器 14 个寄存器、左右功放各 7 个、CAR 7 个、APBIF/DMA/路由 8 个、I²S 3 个。
  - 引擎没开时不读 APBIF/DMA；没有刚测到串行时钟时不读 I²S（避免访问停了时钟的外设）。
  - 某颗芯片一次读失败后，这颗芯片余下的寄存器不再读。
- 监视线程判定故障时同样记一份。
- 记录写到注册表 `HKLM\SYSTEM\CurrentControlSet\Services\MochaAud\Diag`，二进制值 `LastRun`、`FirstFail`（本次加载后的第一次失败）、`Monitor`、`LastOther`，每个 264 字节。
- 多了两个内核导入：`RtlCreateRegistryKey`、`RtlWriteRegistryValue`（共 47 个）。

对行为的影响：每次 RUN 请求多 28 次 I²C 读和一次注册表写；其它不变。

## 产物

`build/windows-triad-r7/audio-diag-1/unsigned/MochaAud.sys`，34,816 字节，
SHA-256 `4938667864e588c498c9e72f5e2f263c26b3fc7102a14feac39396bb196531f8`。

## 检查【离线】

```sh
/usr/bin/python3 -B triad-r7/audio-diag-1/check.py --verify
```

回执 `receipt.json`（fdf3e63ef08dd33b442ec2d0b022e98d518df89b48460b2c6f4af87f887f5ba6）：

- 导入只比上一版多那两个，目标系统内核都导出；INF 不变；板级结构布局不变。
- 在 Unicorn 里执行诊断函数的 4 种情况（正常、引擎开但时钟未知、引擎未开、左功放不应答）：设备寄存器写入 0 次；各值落在预期的槽位；受保护的寄存器没有被读；注册表键、值名、类型、长度正确；只保留第一处失败。
- buffer-latch 的 8 个生命周期用例结果逐项相同（回放里两个诊断输出函数换成空操作）。

没有做的：带真实芯片代码的整段冷启动 RUN 序列没有回放；没有在 Windows 里验证注册表写入。

## 读结果

`check.py` 里的 `decode()` 把一条 264 字节的记录解成字段名。寄存器值的含义不在脚本里解释。
