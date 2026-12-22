# Mocha R7：Windows 启动前的 GPU 只读快照

**状态：【真机】2026-12-13 已上板一次，读数完整，校验和吻合。GPU 供电轨断开，钳位在，所以 `BOOT_0` 不提议读。**

- 机主明确同意后，用 `fastboot boot` 临时启动了一次，未刷写。
- 主机侧回执：[../2026-12-13T014612+0800-gpu-facts-1-boot.json](../2026-12-13T014612+0800-gpu-facts-1-boot.json)，SHA-256 `bde9939f…`。
- 现场记录：[../2026-12-13-gpu-facts-1-field.json](../2026-12-13-gpu-facts-1-field.json)，SHA-256 `92870388…`。
- 照片两张，SHA-256 分别为 `57a9197e…` 和 `291427c6…`，两张读数相同。

## 真机读数（2026-12-13）

抄录在 [field-2026-12-13-transcription.txt](field-2026-12-13-transcription.txt)（SHA-256 `9b763559…`），算出的校验和与屏幕上的 `sum=16001300` 一致。

| 项 | 读数 | 结论【真机】 |
|---|---|---|
| SMPS45（vdd_gpu） | 0x28 = `00`，0x2b = `42`，0x44 = `10`，两次相同 | 配置为关、状态为关；独立 SMPS45 拓扑；电压档 66，标称 1.10 V，但没有打开 |
| `PMC_GPU_RG_CNTRL_0` | `00000001` | 钳位在 |
| `CLK_OUT_ENB_X` | `01020000` | `gpu_ref`（第 24 位）开着；第 17 位也为 1，未解读 |
| `RST_DEVICES_X` | `00000000` | GPU 不在复位中 |
| `PLLP_OUTC` | `00030000` | `pll_p_out5` 开着，分频复位已释放；分频字段为 0 |
| `MC_CLIENT_HOTRESET_CTRL_1` / `STAT_1` | `00000000` / `00000004` | 控制位为 0，状态位 2 为 1，原因未解读 |

7 项检查中，第 1、2 项（供电轨）和第 3 项（钳位）不成立，**所以不提议读 `BOOT_0`**。用 [../gpu-boot0-read](../gpu-boot0-read/README.md) 的 `replay.py --facts` 判，门控值为 `00000087`：供电两项、钳位、热复位状态都不满足。那个观察器在这个状态下只会输出 `skipped`。

对照原厂源码：

- 【源码事实】原厂下电函数（`powergate-t12x.c:406-447`）走完后，状态应该是：内存刷新已请求、钳位、复位、关时钟、断供电。真机状态不是这样：复位已释放，两路时钟开着，热复位控制位为 0。
- 【源码事实】原厂首次上电时跳过开时钟，因为“参考时钟本来就开着”（`:471-475`）。这里 `gpu_ref` 和 `pll_p_out5` 确实开着。
- 【推断】分频字段为 0 时，`pll_p_out5` 跑在 PLLP 的频率上；原厂驱动会把它设成 204 MHz（`platform_gk20a_tegra.c:380`）。频率没有测量。

**对 Windows 驱动的含义【推断】**：上电序列要从打开 vdd_gpu（写 PMIC）做起，然后按原厂顺序处理：断言复位、松开钳位、释放复位、内存刷新完成。这一步要写 PMIC 和 PMC，属于主动改变硬件状态的实验，需要另行设计和授权。


## 为什么做

交接文档 §5.3 和 §9.2 指出，GPU 的板级供电、时钟、复位目前只有模型，没有真实寄存器读数。在 Windows 驱动里接入任何上电序列之前，最便宜的第一步是：在 U-Boot 把控制权交给 Windows 之前读一次 GPU 相关状态，不做任何改动。

这次快照要回答的问题：

- GPU 供电轨（vdd_gpu，即 TPS65913 的 SMPS45）当时是开还是关；
- 钳位有没有放开；
- 参考时钟有没有打开；
- GPU 是否在复位中；
- GPU 的内存客户端是否被挂起。

读数会决定两件事：Windows 驱动的上电序列要从哪一步做起；下一次能不能提议读 GK20A 的 `BOOT_0`。

## 先更正一个容易误读的点：PWRGATE_STATUS 第 1 位

12 月 12 日真机读到的 `PWRGATE_STATUS` 是 `01fec15f`（见 [../cpu-board-facts](../cpu-board-facts/README.md)），其中第 1 位为 1。在 U-Boot 的分区编号里，1 就是 `TEGRA_POWERGATE_3D`（`build/u-boot-src/arch/arm/include/asm/arch-tegra/powergate.h:8`，SHA-256 `88ca4894…`）。

但这一位**不能**说明 GPU 当时已经上电【源码事实】。原厂 T12x 代码不用它来判断 GPU：

- `tegra12x_powergate_is_powered()` 遇到 GPU 分区时，只看 vdd_gpu 供电轨的状态（`powergate-t12x.c:724–735`，`:730`）；
- GPU 的上电和下电走 `tegra12x_gpu_unpowergate()` / `tegra12x_gpu_powergate()`（`:449`、`:406`），做法是开关供电轨、设置钳位、操作复位；
- GPU 分区从不经过 PMC 的 `PWRGATE_TOGGLE`（`:642–684`：其他分区才走 `tegra_powergate_set()` 或 t1xx 通用路径）。

来源是本地的原厂内核源码 `.deps/mocha-touch-kernel-temp`（`HighwayStar/android_kernel_xiaomi_mocha`，提交 `3a331b14`），`arch/arm/mach-tegra/powergate-t12x.c` 的 SHA-256 为 `bb6d39516be1af708fc12b2184b538ff436a45810c59c42e8497b2be2e69cd35`。

## 读什么

一共 6 个 32 位寄存器和 6 个 PMIC 字节，不写任何东西。

[gpu-facts.c](gpu-facts.c) 只在 CPU0 上运行。它不调用任何函数，没有外部符号，只往调用方的 `out[6]` 里存值。链接后的指令只有 `bx ldr str` 三种。

每个寄存器都是常开模块（PMC、CAR、MC）里的寄存器，并且原厂非安全内核为 GPU 分区或它的时钟访问过：

| 行 | 寄存器 | 地址 | 原厂访问先例 | 看哪一位 |
|---|---|---|---|---|
| `pmc gpu_rg` | `PMC_GPU_RG_CNTRL_0` | `0x7000e6d4` | `powergate-t12x.c:291` 定义；`:419` 下电前写 1，`:491` 上电后写 0 | 第 0 位：GPU 供电轨钳位 |
| `car enb_x` | `CLK_OUT_ENB_X` | `0x60006280` | `tegra12_clocks.c:70` 定义；外设时钟初始化（`:4348` 起）在 `:4413` 读取，X 组的 adx1、afc0–5 等都走这里（`:7938–7946`） | 第 24 位：`gpu_ref`（时钟号 184，`:7593–7598`；`184/32=5` 落在 X 组，`:713–723`） |
| `car rst_x` | `RST_DEVICES_X` | `0x6000628c` | `:56` 定义；初始化在 `:4373`、`:4416` 读取；`gpu_ref` 使能时在 `:4438` 读取 | 第 24 位：GPU 复位 |
| `car pllp_outc` | `PLLP_OUTC` | `0x6000667c` | `pll_p_out5` 定义在 `:6429–6437`（`.reg = 0x67c`，`reg_shift 16`）；分频时钟初始化在 `:4162` 读取 | 第 16、17、18 位和 31:24 分频，由 [../gpu-pwr-clock/decode.c](../gpu-pwr-clock/decode.c) 解码。原厂把 `pll_p_out5` 作为 gk20a 的 `pwr` 时钟（`:8330`） |
| `mc hotrst_ctrl1` | `MC_CLIENT_HOTRESET_CTRL_1` | `0x70019970` | `powergate-t12x.c:288` 定义；`:355`、`:394` 读改写。GPU 是 MC 客户端 34（`:41`、`:55`），落在本寄存器第 2 位 | 第 2 位：GPU 内存客户端是否被要求挂起 |
| `mc hotrst_stat1` | `MC_CLIENT_HOTRESET_STAT_1` | `0x70019974` | `:289` 定义；`:307`、`:309` 读取 | 第 2 位：挂起是否已经完成 |

基地址核对：

- CAR `0x60006000`（`iomap.h:256`）；
- PMC `0x7000e400`（`iomap.h:631`）；
- T12x 的 MC `0x70019000`（`iomap.h:658`）。
- `pmc_read`、`mc_read` 都是对这些基地址的 `readl`（`powergate-priv.h:40–60`）。

文件哈希：

- `tegra12_clocks.c` `d1b34ea0df2bc1f2c97be1411226c6129c4218b9cf21db5dfeda509c67c47a51`
- `iomap.h` `35ab72d5943e748fd5dc6412ac3fe19db52cb9f5b01b932109e3335db1b49ee2`
- `powergate-priv.h` `5909b47518994d976a0ff19b67a6c45286252486ff6397e333b11bd9f4ead9e9`
- `powergate.c` `713f67fbd70736d784792d5478621f4bd4619528a14e3b7405e2be98592d4cfc`

`PMC_GPU_RG_CNTRL_0` 在原厂代码里只有写，没有读。12 月 12 日的观察器读过 `PWRGATE_TOGGLE`，依据也是原厂对它的写入（见 ../cpu-board-facts 的"局限"一节），这里沿用同一条判据："原厂非安全代码访问过的寄存器"。

### PMIC（TPS65913，I2C5 上的 0x58）

[observe.h](observe.h) 用 U-Boot 自己的接口读 PMIC，先读 `0x44`、`0x28`、`0x2b`，再按相反顺序各读一遍（顺序与 [../gpu-smps45-state/state.c](../gpu-smps45-state/state.c) 相同）：

- 找设备的方式与 `board/xiaomi/mocha/mocha.c:27` 的 `pin_mux_mmc()` 完全相同：`i2c_get_chip_for_busnum(0, 0x58, 1, &dev)`。U-Boot 每次启动都会这样找一次，然后读写 `0xfb`、`0xfe`（`mocha.c` SHA-256 `3a49f8dd…`）。
- 每个字节调用一次 `dm_i2c_reg_read()`：先发一个寄存器指针字节，再收一个数据字节（`drivers/i2c/i2c-uclass.c:224–234`，经 `dm_i2c_read()` `:133`；SHA-256 `f621ff89…`）。这与 `pin_mux_mmc()` 里 `dm_i2c_reg_clrset()` 的读取部分是同一条路径。
- 不写 PMIC 寄存器，不扫描总线，不读中断状态寄存器。
- 第一次失败就停止读 PMIC。没读的字段显示 `80000000`。

原厂先例：[../gpu-smps45-state](../gpu-smps45-state/README.md) 从固定的 MiCode 提交 `79b4898e` 取出原厂 Palmas 驱动，在模型上执行了原厂的读取片段：

- 探测时读 `0x44` 判断拓扑；
- `is_enabled` 读 `0x28`；
- 取电压读 `0x2b`。

见该模块 `native.py:12–15`，回执 SHA-256 `938c29d0…`。

## 不读什么

- **GK20A 寄存器窗口**（`0x57000000`，包括 `BOOT_0`）：分区可能断电、被钳住或在复位中，这时去读可能让总线挂住，本地也没有任何依据说明可以安全读取（../gpu-upstream、../gpu-apertures 都只说"映射不等于可以访问"）。本次快照先回答上面几个问题。只有当它们全部满足时，才提议下一次单独读 `BOOT_0`，那一次仍需单独同意。
- **MC 视频保护区（VPR）寄存器**：U-Boot 只在安全态写它们（`arch/arm/mach-tegra/gpu.c:18–37`，SHA-256 `ab84dc42…`），而本板 U-Boot 运行在非安全态（12/07、12/12 两次都打印了 `CPU is in NS mode`）。本地原厂源码里也没找到对它们的读取。
- **PMC `PWRGATE_STATUS`**：原因见上一节。
- 没有屏障，没有缓存、时钟、复位或电源操作。

## 屏幕输出

```
Mocha R7 | GPU facts before Windows (read only)
reading 6 registers
begin schema=gpu-facts/1
pmc gpu_rg=xxxxxxxx
car enb_x=xxxxxxxx rst_x=xxxxxxxx pllp_outc=xxxxxxxx
mc hotrst_ctrl1=xxxxxxxx hotrst_stat1=xxxxxxxx
reading PMIC 0x58 on I2C bus 0
pmic chip=xxxxxxxx
pmic r44=xxxxxxxx r28=xxxxxxxx r2b=xxxxxxxx
pmic r2b=xxxxxxxx r28=xxxxxxxx r44=xxxxxxxx
end result=read sum=xxxxxxxx
Mocha R7 | read only | Windows continues in 30 seconds
```

- 两条 `reading` 行都是先刷新到屏幕上，再开始读。如果读寄存器时 CPU 停住，最后一行是 `reading 6 registers`。如果停在 I2C，最后一行是 `reading PMIC…`，这时三行寄存器值已经显示出来了。
- `chip` 是查找 PMIC 设备的返回值：0 表示成功，否则是负的 errno。`r44` 等是 `dm_i2c_reg_read()` 的返回值：0–255，或者负的 errno。
- `sum` 是 13 个值逐个循环左移一位再异或的结果，用来检查照片抄录。

## 判读

把照片上从 `begin` 到 `end` 的 9 行照 [transcription-template.txt](transcription-template.txt) 抄下来，然后运行：

```bash
python3 -B triad-r7/gpu-board-facts/replay.py --decode "抄录.txt"
```

以下任何一种情况，命令都会直接报错：

- 缺行；
- 某个值不是 8 位十六进制；
- 校验和不符；
- PMIC 各字段的模式不合理，比如读失败之后还有字节，或者查找设备失败后仍有读数。

通过后会输出：

- 13 个原始值；
- `pll_p_out5` 的解码，由 ../gpu-pwr-clock 的 `MochaPwrDecode` 给出；
- SMPS45 的解码：把 6 个字节按顺序喂给 ../gpu-smps45-state 的 `MochaSmps45Observe`，得到 `SmpsObserved`、`SmpsOtherTopology`（组合轨）、`SmpsChanged`（两次采样不一致）等结论；
- `pmic_fields`：读到的字节的原始位段（`0x44` 第 5 位，`0x28` 的 ACTIVE、SLEEP、STATUS、第 6 位，`0x2b` 的选择码和倍程位），以及两次采样是否相同。它只供阅读，不参与下面的检查。这样即使上一项给出"无电压设定"之类的拒绝，开关位也不会丢；
- 下面 7 项状态检查。

| 检查 | 对 Windows 驱动上电序列的含义（原厂顺序见 `powergate-t12x.c:449–500`） |
|---|---|
| SMPS45 配置为开（`0x28` 第 1:0 位不为 0） | 为 0 时，驱动要先开供电轨。这是寄存器配置，不是电压测量 |
| SMPS45 状态为开（`0x28` 第 5:4 位不为 0） | 同上，是 PMIC 报告的状态 |
| 钳位已放开（`PMC_GPU_RG_CNTRL_0` 第 0 位 = 0） | 为 1 时，驱动要在复位期间写 0 |
| `gpu_ref` 已打开（`CLK_OUT_ENB_X` 第 24 位 = 1） | 原厂内核假定第一次上电时它已经打开（`:472–483` 注释），这一项可以核对这个假定 |
| GPU 已出复位（`RST_DEVICES_X` 第 24 位 = 0） | 为 1 时，驱动要在放开钳位之后撤销复位 |
| `pll_p_out5` 已打开（`PLLP_OUTC` 第 17、16 位 = 1） | 原厂把它作为 GPU 的 `pwr` 时钟 |
| GPU 内存客户端未被挂起（`MC_CLIENT_HOTRESET_CTRL_1` 第 2 位 = 0） | 为 1 时，驱动要清掉这一位（原厂的 `mc_flush_done`） |

PMIC 解码不是 `SmpsObserved` 时，两项供电轨检查都显示为未知（`null`）。**前 5 项全部成立时，判读结果才会写"可以提议读 `BOOT_0`"**。这只是提议的前提，不是安全证明，读 `BOOT_0` 那一次仍需机主单独同意。

（12 月 13 日补充）读 `BOOT_0` 的观察器已经离线写好，见 [../gpu-boot0-read](../gpu-boot0-read/README.md)。它在运行时复查本表 7 项，外加 `MC_CLIENT_HOTRESET_STAT_1` 第 2 位，8 项全部成立才读一次。这个条件比上面的“前 5 项”更严。它还没有打包，也没有上板。要用本快照的抄录判断那 8 项，运行 `python3 -B ../gpu-boot0-read/replay.py --facts 抄录.txt`，就能直接得到 8 项结论和门控值。

## 镜像

| 项 | 值 |
|---|---|
| 文件 | `build/windows-triad-r7/ram-passive-gpu-facts-1/mocha-triad-passive-gpu-facts-1.img` |
| 大小 | 269,516,800 字节 |
| SHA-256 | `50cc96901a90a4ed6c846c89cfb61a2162f17a725b32cc92f5d3c919b47fd756` |
| 符号表 `firmware.nm` | `afef1e9d0e91ee4d381c09efc54abcf3ec918f491db9c9620546a31c5318a679`（与 receipt.json 记录的相同） |
| 构建回执 `verification.json` | `276378e61a9e5453fae6b1e36d833076be6697a59a9cc8286c6cf328e7938643` |
| 打包后回放 [replay.json](replay.json) | `1a08e5df76756e17f478acf06d5553dbd0b0b42abfe4797fea1453a28c5f269c` |

镜像由 [pack.py](pack.py) 生成。它和 12 月 12 日的观察器镜像（[../cpu-board-facts](../cpu-board-facts/README.md)，`9d8ba2c6…`）共用以下部分：

- 同一构建流程：../cpu-mp-field/build.py（`9d45b0e5…`）；
- 同一 256 MiB RAM 盘：GPT `921cb428…`，整盘与来源镜像逐字节相同；
- 同一个只发布 CPU0 的被动发布器，被动 ACPI 回放结果与身份对照相同；
- 物理块设备的写入和擦除桩同样返回 0。

唯一的区别是 Windows 分派前的观察器。

`pack.py` 打包前要求链接结果与 [receipt.json](receipt.json) 逐字节一致，包括 `firmware.bin`、符号表、两个目标文件和链接后检查的调用链。打包后：

- 逐字节读回整个镜像：Android 头、整块 GPT、后缀和 DTB；
- 用 ../cpu-mp-field/replay.py 的镜像解析器（固定哈希 `1b96a9ca…`）从镜像中取出 RAM 盘前后的代码和数据，与链接结果逐字节相同；
- 用取出的字节再跑一遍 10 组回放，结果与 receipt.json 相同。

与 12/12 已上板镜像（`9d8ba2c6…`）逐字节比较（2026-12-12，在主机上）：

- 两者大小相同（269,516,800 字节），256 MiB RAM 盘完全相同；
- Android 头只有载荷大小字段不同：偏移 8 处 1 个字节，载荷小 32 字节；
- DTB 内容相同（`319a5698…`），位置提前 32 字节；
- RAM 盘之前有 118,287 个字节不同，之后有 22,221 个字节不同。原因是两个观察器长度不同，链接后其后的代码和数据整体换了地址。

所以"只换了观察器"不能靠这次字节比较证明，靠的是链接层面的检查：393 个输入中只替换 1 个、新增 1 个，目标文件哈希见"文件与哈希"一节。

## 上板（必须机主同意）

2026-12-13 已按下面的条件和步骤上板一次（结果见开头）。前置条件引自交接文档 §11，缺一不可：

- 机主明确说"可以开始本次测试"；
- 核对设备：serial `YOUR_SERIAL`，product `Mocha`，bootloader `tegra-19r15.1-android-4.4-98-gbf89846`；
- 原 TF 卡取出，卡槽为空；
- 镜像 SHA-256 与上表一致；只用 `fastboot boot`，**不执行 `flash`**。

**单一判据：** 照片上能读出从 `begin schema=gpu-facts/1` 到 `end result=read sum=…` 的 9 行，并且 `--decode` 的校验和通过。

步骤：

1. 主机自检（不访问设备）：`python3 -B triad-r7/gpu-board-facts/fieldboot.py --check`。它核对镜像、两份构建回执、打包后回放回执和 fastboot 辅助代码的哈希。2026-12-12 已运行一次，通过，没有查询任何设备。
2. 平板进入 fastboot 画面，用 USB 连上电脑，原 TF 卡已取出。然后运行 `python3 -B triad-r7/gpu-board-facts/fieldboot.py --boot --tf-removed`。[fieldboot.py](fieldboot.py) 的设备步骤与 12 月 12 日用过的 ../cpu-board-facts/fieldboot.py 相同，只改了主机侧回执里的三处文字：回执文件名、回放回执路径和观察目标说明。设备步骤依次是：
   - fastboot 下只有 `YOUR_SERIAL` 一台；
   - product 为 `Mocha`；
   - bootloader 版本与记录一致；
   - 下载上限够用；
   - 发送前再查一次序列号。

   然后执行一次 `fastboot -s YOUR_SERIAL boot <镜像>`，不重试。主机侧回执以只新建的方式写到 `triad-r7/<时间>-gpu-facts-1-boot.json`。
3. 屏幕出现 `begin` 到 `Windows continues in 30 seconds` 后，在 30 秒内拍照，建议拍两张。
4. 拍到后可以长按电源断电。之后的路径与 12 月 12 日相同，只有 CPU0。
5. 照 [transcription-template.txt](transcription-template.txt) 抄录成文本文件，然后运行 `python3 -B triad-r7/gpu-board-facts/replay.py --decode <抄录文件>`。

**停止条件。** 以下任何一种情况发生，都断电并结束本次测试，不重试，不换别的命令：

- `fastboot boot` 返回错误；
- 120 秒内没有出现横幅；
- `reading 6 registers` 之后 10 秒内没有出现 `begin`，说明某次寄存器读取让 CPU 停住了。拍照；如果屏幕上有 abort 信息，记下 `pc`，对照 `firmware.nm` 中的 `mocha_gpu_facts`（`0x80a82ef4`）；
- `reading PMIC…` 之后 10 秒内没有出现 `pmic chip=` 等行，说明 I2C 停住了；
- 任何异常发热或花屏。

## 离线检查

在项目根目录运行：

```bash
python3 -B triad-r7/gpu-board-facts/build.py --verify
```

```bash
python3 -B triad-r7/gpu-board-facts/replay.py --selftest
```

```bash
python3 -B triad-r7/gpu-board-facts/pack.py --verify
```

```bash
python3 -B triad-r7/gpu-board-facts/fieldboot.py --check
```

- **`pack.py --verify`**（约 1 分钟）：在临时目录里从头重新链接、打包和回放，与已发布的 4 个文件和 [replay.json](replay.json) 逐字节比较。
- **`fieldboot.py --check`**：只核对哈希，不运行 fastboot，不访问任何 USB 设备。

**`build.py --verify`**（本机实测 2–8 分钟，临时目录放在 `/var/tmp`，结束时清理）重新运行下面全部步骤，生成的回执必须与 [receipt.json](receipt.json) 逐字节相同：

- **链接：** 从 ../cpu-mp-field 能逐字节复现的身份对照链接出发（`control.bin` `7e78f81c…`）。只替换 `diagnostic.o`，新增 `gpu-facts.o`，其余 391 个输入与对照相同，共 393 个。
- **对象检查：** `gpu-facts.o` 没有外部依赖，只导出 `mocha_gpu_facts`。
- **链接后检查：**
  - 没有副核或 MP 查询符号；
  - 物理块设备的写入和擦除桩仍返回 0；
  - 内嵌的仍是只发布 CPU0 的 ACPI 表；
  - Windows 分派只经过一次观察器，就在 `do_bootefi_exec` 之前；
  - 观察器只调用 `puts printf video_sync_all udelay mocha_gpu_facts i2c_get_chip_for_busnum dm_i2c_reg_read`，没有间接跳转，静态调用顺序与源码一致；
  - 读取函数不调用任何函数，不含 `mcr/smc/msr/dsb/stm/push/strb/strh/...`。
- **回放：** 在 Unicorn（Cortex-A15）里执行链接好的观察器和读取函数，共 10 组合成数值：
  - 3 组全部成功；
  - 查找 PMIC 设备失败 1 组；
  - 第 0–5 次 PMIC 读取分别失败，6 组。

  每组都检查：
  - 恰好按设计顺序做 6 次 32 位外设读取，没有外设写入；
  - 读取函数只往 `out[]` 里存值；
  - I2C 只查找一次（总线 0、地址 0x58、1 字节偏移），寄存器顺序正确，失败即停；
  - 两条 `reading` 行都在对应读取之前刷新；
  - 屏幕文本和校验和与输入一致；
  - 最后是刷新显示，然后 `udelay(30000000)`。
- **判读与抄录自检：**
  - 7 项状态检查中，每项单独扰动只翻转对应那一项；
  - 组合轨、两次采样不一致、无电压设定、读失败、查找失败这 5 种情况，都让供电轨两项显示为未知；
  - 11 组数值的 1,232 个单数位抄错、99 个缺行，以及 3 种不合理的 PMIC 模式，全部被拒。
- **13 个变异全部被拒。** 每个变异都重新编译、重新链接，然后回放和链接后检查各跑一遍，两边的结果都记进回执。要求是：单靠回放就必须拦下每一个变异。

| 变异 | 文件 | 回放 | 链接后检查 |
|---|---|---|---|
| 读 GK20A 窗口 | gpu-facts.c | 未映射的读取 | 通过（静态看不出） |
| 读之前先写钳位 | gpu-facts.c | 外设写入 | 通过 |
| 少读 MC 挂起状态 | gpu-facts.c | 读取序列 | 通过 |
| 在总线 1 上找 PMIC | observe.h | I2C 调用参数 | 通过 |
| 用读改写接口读 PMIC | observe.h | 执行到观察器以外的代码（`dm_i2c_reg_clrset`） | 观察器调用了不允许的函数 |
| 读 SMPS45 的 FORCE 寄存器代替电压 | observe.h | I2C 寄存器序列 | 通过 |
| PMIC 读失败后继续读 | observe.h | 失败后的读取 | 静态调用顺序 |
| 查找失败仍去读 | observe.h | 失败后的读取 | 通过 |
| `reading` 行在读取之后才刷新 | observe.h | 事件顺序 | 静态调用顺序 |
| PMIC 行没有刷新就开始 I2C | observe.h | 事件顺序 | 静态调用顺序 |
| CAR 值打印顺序错 | observe.h | 屏幕文本 | 通过 |
| 校验和漏掉 chip 值 | observe.h | 屏幕文本 | 通过 |
| 等待缩短为 3 秒 | observe.h | 结尾 | 通过 |

## 文件与哈希

2026-12-12 复验输出：`OK: 10 replay cases, 13 mutations rejected; raw 403c096d3f46b9ee`。

| 文件 | SHA-256 |
|---|---|
| [gpu-facts.c](gpu-facts.c) | `bc671e2e2b5a4c6ef3799addee1d9350169d87c47013808ba47bd26b9cc6a434` |
| [observe.h](observe.h) | `1b42f426b9e63a8f65da7d12801fbe853ebea683910c7f242276af9e2e94e7be` |
| [build.py](build.py) | `74deeea5157428ea04042cb43b283ce126faea9914024587ba9a02941cae6778` |
| [replay.py](replay.py) | `3b028cfaa0cc5a17f0caffbbef574e8b45276a0e3c3e5b2ac28dbe9d00ced69f` |
| [transcription-template.txt](transcription-template.txt) | `580d67dc03ee2160ed93910e60f53d814197e0004e59e08edc4d237a6f287230` |
| [receipt.json](receipt.json) | `80b8813a6a1dce917d9d5da2e8269c262fe0feb08241a8d1849a20e650489d06` |
| [pack.py](pack.py) | `b51438120193e87bb22d6630691713981ed1228b9c9e780e7429b830ae0520a4` |
| [replay.json](replay.json) | `1a08e5df76756e17f478acf06d5553dbd0b0b42abfe4797fea1453a28c5f269c` |
| [fieldboot.py](fieldboot.py) | `bc663e23efafb03ef0f6a0dc8bf2b2718eef0e937ad16da8e58e6c9964f0357f` |

链接结果（回执 `link` 一节）：

| 项 | 值 |
|---|---|
| 链接后的 `firmware.bin` | `403c096d3f46b9ee5d39d82da691d0a4216a90153c855b3a6e0aa5acd1328065` |
| 符号表（`nm -n`） | `afef1e9d0e91ee4d381c09efc54abcf3ec918f491db9c9620546a31c5318a679` |
| `gpu-facts.o` | `633ec183227dc72bd5822dd121d69714e6ad8a40bcb68d5fee4734504af2b080` |
| 带观察器的启动器目标文件 | `35273630ab9bb37a9bc1efac40f472fdff822e23f76dfa911819c6919429c4a3` |
| `mocha_show_gpu_facts` / `mocha_gpu_facts` | `0x80a82918` / `0x80a82ef4`（上板时若屏幕有 abort 信息，可用 `pc` 对照） |

README 本身不在回执里。

## 局限

- **回放里的数值都是合成的，不是预测。** 回放只能说明代码读哪些地址、按什么顺序读、怎样显示。
- **回放不能证明这些地址在本板的非安全态下可读**，也不能证明 I2C 传输的行为与 `pin_mux_mmc()` 的一样。`dm_i2c_reg_read()` 以下的代码（`dm_i2c_read()`、Tegra I2C 驱动）是对照链接里未改动的目标代码，在回放中用桩代替，没有模拟。
- **寄存器含义来自原厂源码和两个现有解码器，没有核对 Tegra124 技术参考手册。**
- **SMPS45 的 ACTIVE、STATUS 是 PMIC 的配置和状态字段，不是电压测量。** 两次采样相同，也排除不了中间曾经改变又恢复。
- **快照只反映 U-Boot 交给 Windows 之前那一刻。** Windows 启动后，没有任何驱动管理这些状态。
