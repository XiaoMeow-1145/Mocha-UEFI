<div align="center">

# Mocha-UEFI

**让 2014 年的小米平板 1 运行 Windows 10**

[![构建](../../actions/workflows/build.yml/badge.svg)](../../actions/workflows/build.yml)
[![许可证](https://img.shields.io/badge/许可证-MIT-blue)](LICENSE)
![状态](https://img.shields.io/badge/状态-半成品-orange)

简体中文 | [English](README.en.md)

</div>

小米平板 1（代号 mocha）用的是 NVIDIA Tegra K1，一颗 32 位的 ARM 处理器，出厂只有安卓。
这个项目给它写了 UEFI 固件和一套 Windows 驱动，让它能从内存卡启动 Windows 10 桌面版，原来的安卓照常能用。

> [!WARNING]
> **这是半成品，只在作者自己的一台平板上试过。** 有些功能还没做完，用着可能会蓝屏。请不要拿它当日常系统，也不要用在唯一的一台平板上。

**目录**：[能做什么](#能做什么) · [怎么启动的](#怎么启动的) · [下载和使用](#下载和使用) · [自己编译](#自己编译) · [源码在哪](#源码在哪) · [常见问题](#常见问题) · [参与](#参与)

## 能做什么

更新于 2026 年 12 月 28 日。✅ 和 🚧 都是在真机上看到的结果。

| | 功能 | 说明 |
| :-: | --- | --- |
| ✅ | 处理器和内存 | 四个核心都能用，1.02 GHz；内存 1.94 GB |
| ✅ | 屏幕 | 1536 × 2048，可以换分辨率 |
| ✅ | 触摸和按键 | 触摸屏、音量键、电源键、三个触摸键和它们的背光。真机上只试过 Atmel 1664T，[别的触摸芯片](#常见问题)还没试过 |
| ✅ | 声音 | 左右喇叭都响 |
| ✅ | 电量 | Windows 里能看到 |
| ✅ | 内存卡 | 系统就装在上面 |
| 🚧 | Wi-Fi | 能上网。目前要从电脑启动固件才有；偶尔蓝屏的问题刚修过，还在观察 |
| 🚧 | 显卡 | 12 月 30 日：桌面由显卡画，横屏也行；普通程序能用到 Direct3D 10.1；频率自动调，最高 852 MHz。自己的测试全部通过，游戏还没怎么试。源码在这里，工具做出来的系统里还没有这个驱动 |
| 🚧 | 平板的内部存储 | 只能读，不能写 |
| 🚧 | 运行 x86 程序 | 靠自己写的 [x86run](x86run)，能打开一部分，会卡，也会崩溃 |
| 🧪 | 自动调频、USB 接设备、更快的充电 | 代码写好了，还没在平板上试过 |
| ❌ | 相机、蓝牙 | 还没有驱动 |

✅ 能用　🚧 能用一部分　🧪 没在真机上试过　❌ 没有

## 怎么启动的

```mermaid
flowchart LR
    A["平板开机"] --> B{"启动菜单"}
    B -->|"5 秒不按键"| C["安卓"]
    B -->|"选 Windows"| D["UEFI 固件"]
    P["电脑 fastboot boot"] -->|"临时启动"| D
    D --> E["叫醒四个核心"]
    E --> F["内存卡上的 Windows"]
    F --> G["本项目的驱动"]
```

1. **固件**由 [U-Boot](https://www.u-boot.org/) 改成。它接在小米原来的引导程序后面运行，叫醒其余核心，再用 ACPI 表告诉 Windows 这台平板有哪些硬件。
2. **Windows** 整个装在内存卡上，不占用平板自己的存储。
3. **驱动**负责屏幕、触摸、声音、无线等硬件。这台平板从来没有过 Windows 驱动，都要自己写。

启动固件有两种办法：用电脑执行 `fastboot boot` 临时启动一次，不改动平板；或者把带菜单的固件刷进启动分区，以后不用电脑。

## 下载和使用

到 [发布页面](https://github.com/XiaoMeow-1145/Mocha-UEFI/releases) 下载**刷系统工具**。它用你自己的 Windows 映像做出平板能用的系统，写进内存卡，再逐个文件读回来核对。

![刷系统工具的界面](docs/images/flash-tool.png)

| 你的电脑 | 下载 | 打开 |
| --- | --- | --- |
| Windows 10（1703）或更新，64 位 | `mocha-flash-tool-windows.zip` | 解压，双击“刷系统.exe” |
| Ubuntu 24.04 或类似的 Linux | `mocha-flash-tool-linux.zip` | 解压，运行“刷系统” |

> [!WARNING]
> **请用 v0.2.3 或更新的版本。** 用 v0.2.2 和更早的工具刷的卡，一开机就会蓝屏，和内存卡的容量没有关系。已经刷好的卡不用重刷，[打个补丁就行](#常见问题)。
>
> 这一版在电脑上检查过，**还没有在平板上开过机**。请用一张空卡试，结果欢迎发到 Issues。

### 第一步：准备东西

| 东西 | 说明 |
| --- | --- |
| 小米平板 1 | 只能是这一款，电量一半以上 |
| 内存卡和读卡器 | 至少 16 GB，建议 64 GB。**卡会被清空**，请先备份 |
| Windows 映像 | Windows 10 的 **ARM32** 版，版本号 **10.0.15035**，企业版，英文，没有被改过。要用的是里面 `sources` 文件夹的 `install.wim` |
| 小米官方系统包（可选） | **V9.2.4.0.KXFCNEK** 的完整包（zip）。工具从里面取无线芯片的固件；没有它也能做，只是没有 Wi-Fi |
| fastboot | 在谷歌的 [Android SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools) 里 |

Windows 映像要自己准备。它是微软的，这个版本没有正式公开过，所以[这里不提供，也不给链接](#常见问题)。

不确定手上的映像对不对？直接在工具里选它，工具会马上告诉你能不能用、哪里不对。也可以在 Windows 电脑上自己看：

```bat
dism /Get-WimInfo /WimFile:D:\sources\install.wim /Index:1
```

要看到的是：体系结构 `arm`，版本 `10.0.15035`，版本类型 `Enterprise`，语言 `en-US`。

### 第二步：做系统包

1. 打开工具，选好 `install.wim`。想要 Wi-Fi 的话，再选小米的系统包。
2. “关掉用户账户控制”这一项自己决定：不关的话，这个版本有好几个自带的程序打不开；关了以后，程序拿到的权限比普通 Windows 大。
3. 点“开始制作”。要空出大约 2 GB 的地方，原来的映像不会被改动。

做好的“系统”文件夹里有微软的文件，请只给自己用。

### 第三步：写进内存卡

照着工具的提示选卡、确认、等它写完。中途断了不会伤到平板，重新写一次就行。写完点“安全弹出”再拔卡。

### 第四步：启动

1. 平板完全关机，插上卡。
2. 拔掉平板的数据线，按住音量减和电源键，进到 fastboot 画面。
3. 用数据线连上电脑，在工具的文件夹里运行：

   ```bash
   fastboot boot 平板固件/带无线-从电脑临时启动.img
   ```

第一次启动要十几分钟，中间会黑屏或自己重启。**每次重启都会回到安卓**，要再运行一次上面的命令，Windows 才能接着装。这个命令不改动平板里的任何东西。

作者自己用的带启动菜单的固件不用连电脑，但里面有小米的安卓内核，不能放在这里。

## 自己编译

不想自己装环境的话，每次提交后 GitHub 都会自动编译，成品在 [Actions](../../actions) 页面下载。

<details>
<summary><b>刷系统工具</b></summary>

Windows 版用系统自带的编译器，什么都不用装：

```bat
flash-tool\windows\build.cmd
```

Linux 版是 Python 写的，不用编译。装好这些就能运行 `flash-tool/刷系统`：

```bash
sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 ntfs-3g wimtools pkexec
```

</details>

<details>
<summary><b>基础版 UEFI 固件</b></summary>

这是最早的版本，能启动到 UEFI。四核、无线、启动菜单等是后来加的，见下面的说明。

```bash
sudo apt install build-essential bc bison flex swig curl gcc-arm-linux-gnueabihf device-tree-compiler python3-dev python3-setuptools python3-pyelftools libssl-dev libgnutls28-dev uuid-dev
make -j4 mocha
```

成品是 `build/mocha/u-boot-dtb.bin`。临时启动的方法见[早期记录](docs/EARLY-NOTES.md)。

</details>

<details>
<summary><b>平板上的软件（设备管理、x86run）</b></summary>

```bash
sudo apt install clang-18 lld-18 llvm-18
python3 github/ci/programs.py out
```

</details>

**现在还不能照着编译的**：最新的固件和 Windows 驱动。它们的脚本要用微软的驱动开发包、厂商固件和作者电脑上的中间文件，这些不在仓库里。源码都在，可以看，可以借用。

## 源码在哪

| 目录 | 内容 |
| --- | --- |
| [`flash-tool/`](flash-tool) | 刷系统工具 |
| [`patches/`](patches) 和根目录 | 基础版 UEFI 固件 |
| [`triad-r7/`](triad-r7) | 后来的每一步改进，一步一个目录，各有说明 |
| [`wifi/`](wifi) [`wifi-ndis/`](wifi-ndis) [`touch/`](touch) [`audio-windows/`](audio-windows) | 无线、触摸、声卡驱动最早的部分 |
| [`control-center/`](control-center) | 平板上的设备管理软件 |
| [`x86run/`](x86run) | 在 ARM32 版 Windows 上运行 x86 程序 |
| [`zh-cn/`](zh-cn) | 制作中文界面的脚本 |
| [`docs/`](docs) | 文档 |

`triad-r7/` 里有几百个目录，不要从头翻。**想找某个驱动，看 [docs/SOURCES.md](docs/SOURCES.md)**，里面写了每个驱动从哪里看起。

### 主要硬件

| 部件 | 型号 |
| --- | --- |
| 处理器 | NVIDIA Tegra K1（T124），四核 Cortex-A15 |
| 显卡 | GK20A（Kepler） |
| 触摸 | Atmel maXTouch 1664T；有的平板是 1066T 或 Synaptics S7040 |
| 无线 | Broadcom BCM4354（SDIO） |
| 声音 | RT5671，两个 TFA9890 功放 |
| 电源、充电、电量 | TPS65913、BQ24192、BQ27520 |

## 常见问题

<details>
<summary><b>哪里能下载 Windows？</b></summary>    
链接发到教程视频里让大家自己去下载

</details>

<details>
<summary><b>一开机就蓝屏，写着 <code>SYSTEM_THREAD_EXCEPTION_NOT_HANDLED</code>？</b></summary>

看第一个参数。是 `0xC0000094` 的话，这是 v0.2.2 和更早的工具的错，不是你刷错了，也不是内存卡的问题：我们写的定时器程序少了一张 Windows 要查的表，内核自检通不过。原因和证据在 [timer-ext-2](triad-r7/timer-ext-2/README.md)。

- **已经刷好的卡**：到[发布页面](../../releases)下载 `mocha-bluescreen-patch.zip`，解压，把卡插到电脑上，双击“双击修复.cmd”。它只换掉卡上的一个文件。
- **还没刷的**：下载 v0.2.3 或更新的工具。旧工具做的“系统”文件夹不能再用，请重新做。

别的参数，或者打了补丁还蓝屏，请拍下整个屏幕，发到 Issues。

</details>

<details>
<summary><b>停在 <code>Card did not respond to voltage select</code>？</b></summary>

固件叫了内存卡，卡没有回答。这时还没读到卡里的任何东西，所以和卡的容量、刷了什么系统都没有关系。先这样试：

1. 拔掉充电器和数据线，把平板**完全关机**，等 10 秒以上。不要用“重启”：重启不会给卡断电。
2. 拔出卡，擦一下触点，再插紧。
3. 按住音量减和电源键进 fastboot，看到画面以后再插数据线，重新启动。

还是一样，就换一张卡试。能自己给卡断电再试的固件正在做，还没有放出来。

</details>

<details>
<summary><b>别的平板能用吗？</b></summary>

不能直接用。引脚、供电、芯片接法都是照小米平板 1 写的，在别的设备上运行可能损坏硬件。
同样用 Tegra K1 的设备可以参考其中的驱动源码。

</details>

<details>
<summary><b>启动时说没认出触摸芯片，或者停在 <code>stage=14</code>？</b></summary>

小米平板 1 有三种触摸芯片：Atmel 1664T、Atmel 1066T、Synaptics S7040。以前的固件认不出芯片就停在 `stage=14`，什么系统都不启动。

2026 年 12 月 30 日的固件（[flash-tool/made/boot.img](flash-tool/made/boot.img)）三种都会认，认不出也照样启动，只是没有触摸。真机上只试过 1664T，另外两种只在电脑上模拟过。

没认出来时，屏幕上会有几行 `MTCH` 开头的字，停 8 秒。请把这几行拍下来，发到 Issues。这时触摸屏和三个触摸键都不能用；工具做出来的系统里还没有 USB 驱动，接鼠标也用不了。

</details>

<details>
<summary><b>会不会把平板弄坏？</b></summary>

有风险。固件和驱动直接控制供电和时钟。用 `fastboot boot` 临时启动不改动平板的分区，重启就回到安卓；把固件刷进启动分区的风险更大，刷之前一定要备份原来的分区。

</details>

<details>
<summary><b>能装到平板内部存储里吗？</b></summary>

暂时不能。内部存储的驱动现在只能读，刷系统工具里这个选项也是关着的。

</details>

<details>
<summary><b>为什么有些脚本运行就报错？</b></summary>

很多脚本是作者自己用的，会核对特定的文件和那一台平板，缺一样就停下来。源码里的 `YOUR_SERIAL`、`<workspace>`、`<home>`、`<user>` 是占位符，原来是作者设备和电脑上的名字。

</details>

## 参与

欢迎提 Issue 和合并请求。现在最需要帮忙的是：

- 显卡：Direct3D 11.0，和更多游戏、程序的兼容
- Wi-Fi：信号偏弱，长时间使用是否稳定
- 相机和蓝牙：还没有人开始做

报告问题时，请写清楚从哪种方式启动、做了什么、看到了什么。蓝屏请拍下整个屏幕

## 致谢

固件基于 [U-Boot](https://www.u-boot.org/)。硬件资料参考了[小米公开的内核源码](https://github.com/MiCode/Xiaomi_Kernel_OpenSource)、Linux 和 nouveau。
显卡部分用到 [Mesa](https://www.mesa3d.org/)，刷系统工具的 Linux 版用到 [wimlib](https://wimlib.net/)，x86run 用到 [Wine](https://www.winehq.org/) 的资料。

## 许可证

[MIT](LICENSE)。文件开头写着 GPL-2.0 的，按 GPL-2.0，它们参考或改自 U-Boot 和 Linux。
