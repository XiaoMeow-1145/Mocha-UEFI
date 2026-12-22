# 直接在平板上看 RAM 日志

[独立 RAM 镜像](<../../build/windows-triad-r7/ram-passive-audio-refresh-1/mocha-triad-passive-audio-refresh-1.img>) · [成品读回记录](<../../build/windows-triad-r7/ram-passive-audio-refresh-1/verification.json>)。共 269,516,800 字节，SHA-256：

```text
c88fcbc6736b5dc4585f7c59eb223af0410249913e50ceb27ea61b00ec064243
```

这份独立的 ARM32 15035 PE 在主菜单就绪时自动打开 `X:\MochaTriad\Logs`。原 PE 没有 Windows 资源管理器；这里显示的是真实目录中的文本文件，不是控制台输出的副本。启动时窗口不抢键盘焦点。

## 怎么看

1. 在日志窗口点文件名即可读正文。**Page up / Page down** 翻页；**Files** 回目录；**Console** 或右上角 **×** 回主菜单。
2. 窗口和所读文件每 1.5 秒刷新，也可以点 **Refresh**。关闭后，在主菜单按 **7 + Enter** 重新打开。打开或关闭日志不会启动任何诊断、播放或服务试验。
3. 只列出这个 RAM 目录的 `.TXT`。超过 48 KiB 的文件会标出 **Last 48 KiB**，窗口显示末尾 48 KiB，原始文件没有被截断。要保留现场结果，请在重启前拍照；断电后这个目录不会保留。

| 想看什么 | 什么时候有 | 窗口中的文件名 |
| --- | --- | --- |
| 本次启动各步骤和返回码 | 主菜单出现时 | `SESSION.TXT` |
| 驱动装载、音频服务的原生文字 | 主菜单出现时 | `NATIVE.TXT` |
| CPU 调度、GPU 设备和驱动 | 分别运行菜单 1、2 后 | `CORES.TXT`、`GPU.TXT` |
| 扬声器是否进入播放，在哪里被拒绝 | 菜单 3 后；拒绝时另取快照 | `SPEAKER.TXT`、`SPKDIAG.TXT` |
| 板载播放端点状态和归属、12 项 KS 通路检查 | 菜单 5 后 | `EPOWNER.TXT`、`KSROUTE.TXT` |

## 菜单 6 单独确认

只为看日志不需要选 6。上一版[真机记录](<../2026-12-03-passive-audio-trace.json>)中，唯一播放端点经拓扑确认属于本板，但仍为 `not-present`；KS 声明匹配，扬声器检查停在 `NO_ACTIVE`。这不是说硬件已经发声，也不能据此认定服务启动顺序是原因。

如要在此独立 RAM 启动中测试服务时序，选 **6**，再按 **1 + Enter** 确认。它先取 `RB-OWNER.TXT` 和 `RB-KS.TXT`，不动服务等待 8 秒，再取 `RC-OWNER.TXT` 和 `RC-KS.TXT`。只有两次都读到同一个板载设备的唯一非活动（`not-present`）播放端点、全部 KS 检查匹配，且环境和日志均有效，才尝试依次停止 Audiosrv 和 AudioEndpointBuilder，再按相反顺序启动并核对状态。操作失败会记录恢复结果；不会循环重试。

若到达操作后采样阶段，再等 8 秒并写 `RA-OWNER.TXT`、`RA-KS.TXT`。到 `SESSION.TXT` 看 `REFRESH RESULT`：`STILL_NOT_PRESENT` 表示状态没变；`INCONCLUSIVE` 表示这次不能判断；`ACTIVE_AFTER_CYCLE` 只表示本板端点随后变为活动。最后一种情况下才值得拔掉耳机、单独运行菜单 **3** 做左右声道听测。没有执行的阶段不会补造报告。

## 适用范围

这不是给当前已启动的平板打补丁。先看完或拍下当前日志；另一次测试只用新的独立 RAM 镜像，并先确认原 TF 已取出。不要刷写或更改安全策略。它与上次五项菜单镜像使用相同的 CPU0 固件、音频和触控签名包，没有新增 GPU 驱动。日志窗口在平板上的显示和触控仍待机主实测。

离线回归分别覆盖[图形日志查看器](<log-ui/test.py>)、[服务状态与失败恢复](<scm/test.py>)、[菜单授权与报告解析](<test_trial.c>)。这些测试不执行 Windows 或平板硬件。
