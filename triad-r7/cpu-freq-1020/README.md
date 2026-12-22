# CPU 由 696 MHz 提到 1020 MHz（2026-12-21）

状态：**主机构建、仿真、打包完成（机主 2026-12-21 授权打包）。没有上板，没有读写卡。**

**注意（2026-12-22）：本镜像建在 `../mem-top` 的链接上，带着同一个缺陷：只有 1 颗核心。见 `../mem-top/README.md`。**

## 依据

- 【真机】`../cpu-volt-probe`（23:17 上板）：晶振 12 MHz；PLLX 开且锁定，M 1、N 116、P 1，即 696 MHz；CPU 运行源是 PLLX；
  CPU 供电两个选择寄存器分别是 1.10 V（FORCE）和 1.00 V（VOLTAGE）；温度模块时钟关着。
- 【公开源码】安卓内核 `tegra12_clocks.c`：`pll_x` 的 VCO 范围 1200 到 3000 MHz；改频率的顺序见
  `tegra12_pllxc_clk_set_rate`（不用动态斜坡的那条路）和 `tegra12_super_clk_set_parent`；CPU 时钟源编号 4 是 PLLP，8 是 PLLX。
- 【安卓下读到，见 `../freq-mem/README.md`】内核电压表（锁相环模式）：1020 MHz 要 880 mV，1224 MHz 要 930 mV。

## 做法（`cpufreq.c`）

经 `ld --wrap=efi_watchdog_register` 在 EFI 初始化时运行一次，此时只有 CPU0 在跑。基线是 `../mem-top` 的链接，不含探测代码。

1. 先只读核对 9 项，任何一项不符就**什么都不写**（状态 2，并记下是哪一项）：
   晶振 12 MHz；PLLX 正是开机设置且已锁定；PLLX 不在 IDDQ；CPU 在 PLLX 上；CPU 时钟没有分频；PLLP 开着且没旁路；
   PLLP 为 408 MHz；找得到供电芯片；两个电压选择寄存器都不低于 1.00 V。
2. CPU 运行源切到 PLLP（408 MHz）。
3. PLLX 关使能，N 由 116 改为 170（VCO 1392 → 2040 MHz，P 不变），开使能，等锁定位（每 10 微秒查一次，最多 200 次）。
4. 锁定后 CPU 运行源切回 PLLX，即 12 × 170 ÷ 2 = **1020 MHz**（状态 1）。
5. 新设置没锁定：按同样顺序改回 N 116，锁定后切回 PLLX（状态 3，仍是 696 MHz）。
   两个都没锁定：CPU 留在 PLLP 上（状态 4，408 MHz）。

**不改电压。** 只写两个寄存器：`CCLKG_BURST_POLICY`（只改运行源一栏）和 `PLLX_BASE`。
屏幕上打印一行 `MCF state=… why=… base=… burst=…`；状态不是 1 时停 8 秒供拍照。

## 主机校验【离线】

`build.py --write`、`build.py --verify` 通过；链接 `8ff4cdd79fc7b3d91314e168968a7d23a9a8ec34948c31642569088cb2b6fbb4`。输出 `build/windows-triad-r7/ap-desk4-freq1020-1/`。

- `../mem-top` 的全部检查在本次链接上结果不变；只多 `cpufreq.o`，新符号只有本文件的，不在运行期映像内；入口只被 `efi_init_obj_list` 调用。
- 用锁定位模型仿真真实链接出的代码，共 15 种情形：
  - 与探测读数相同：写入顺序正好是 5 步，结束时 `PLLX_BASE=0x4810aa01`、运行源回到 PLLX。
  - 9 项核对各自不符（12 种情形）：零写入，`why` 与项号一致。
  - 新设置不锁定：改回 696 MHz 并切回 PLLX。
  - 都不锁定：留在 PLLP。
- 每一次写入都核对了两条不变式：CPU 还在 PLLX 上时不写 PLLX；PLLX 没开或没锁定时不把 CPU 切回去。

## 没有验证的

- 真机上锁相环是否按模型锁定。仿真里锁定位、供电芯片、寄存器都是模型。
- 供电芯片哪个选择寄存器真正生效，没有对照手册；所以要求两个都不低于 1.00 V。
- 1020 MHz 所需电压取自内核表，没有在这颗芯片上实测。
- **Windows 下没有任何温度保护。** 四核满载在 1020 MHz 的发热没有测过。电压不变时功耗大致随频率增加，约为原来的 1.5 倍。
- Windows 会不会显示新频率：固件的 SMBIOS 表里没有写处理器速度，按推断是系统自己测的，未验证。

## 镜像【离线】

`build/windows-triad-r7/tf-ap-desk4-freq1020-1/mocha-tf-ap-desk4-freq1020-1.img`，1,329,152 字节，
SHA-256 `c1e8ffde7ed7b69e549dba3bff12d22e9958d61fb05b3ba8d7b6308fdf128264`。只用于 `fastboot boot` 临时启动，不刷写。卡不需要改动。
打包时核对：复位代码与已上板镜像相同；内存释放的界线常量在；提频函数、它的一行文字和两个运行源常量在镜像里；没有探测版的文字；
不是封存镜像，也不是此前任何镜像。`pack.py --publish`、`pack.py --verify`、`fieldboot.py --check` 通过（未查询设备）。

## 上板判据

- 通过：Windows 显示的频率约 1.02 GHz，桌面、四核、触摸、关机照常，使用几分钟机身不明显发烫。
- 没变化：屏幕上 `MCF state=2`（或 3）停 8 秒，Windows 仍显示 696 MHz。拍下那一行。
- 失败：启动时卡死、黑屏、蓝屏、程序异常崩溃。长按电源关机；这一版不写任何永久存储，换回上一版镜像即可。

## 文件

| 文件 | SHA-256 |
|---|---|
| `cpufreq.c` | `14331a584c63f884b3a258ee8e20dd5eb530190cd56310ef9f39f3e2a163ac42` |
| `build.py` | `70b2c92f3a67cee1d1d9013cf021445edd80b398c0861c6c505aec5eb102d990` |
| `receipt.json` | `193591d520cb62d021a3d31fbbd1d223cab2fa0c53c157aa8cd39edf1d4e55fb` |
| `pack.py` | `887820ffc2317fa3732e251b8db52bdb6eff4199549a0af3fd8a199c8eea0c6e` |
| `fieldboot.py` | `cf4b4e86e89b66f5e536817abf02046b4f289ccc5635a65085d29557ffd1dc85` |
