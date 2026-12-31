<div align="center">

# Mocha-UEFI

**Windows 10 on the first Xiaomi Mi Pad, a tablet from 2014**

[![Build](../../actions/workflows/build.yml/badge.svg)](../../actions/workflows/build.yml)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-unfinished-orange)

[简体中文](README.md) | English

</div>

The Mi Pad 1 (code name mocha) has an NVIDIA Tegra K1, a 32-bit ARM chip, and shipped with Android only.
This project adds UEFI firmware and a set of Windows drivers, so that it can start desktop Windows 10 from a memory card. Android keeps working.

> [!WARNING]
> **This is unfinished and has run on one tablet only, the author's.** Some parts are missing, and Windows may crash. Do not rely on it, and do not try it on the only tablet you have.

Most documents in this repository are in Chinese.

## What works

As of 28 December 2026. ✅ and 🚧 were seen on the real tablet.

| | Part | Notes |
| :-: | --- | --- |
| ✅ | CPU and memory | All four cores at 1.02 GHz; 1.94 GB of memory |
| ✅ | Screen | 1536 × 2048, resolution can be changed |
| ✅ | Touch and buttons | Touch screen, volume, power, the three touch keys and their lights. Only tried with the Atmel 1664T; some tablets have an Atmel 1066T or a Synaptics S7040. The firmware looks for all three and starts without touch if it finds none |
| ✅ | Sound | Both speakers |
| ✅ | Battery level | Shown by Windows |
| ✅ | Memory card | Windows runs from it |
| 🚧 | Wi-Fi | Works, but only when the firmware is started from a computer; a rare crash was fixed recently and is being watched |
| 🚧 | GPU | December 30: the desktop is drawn by the GPU, in landscape too; ordinary programs get Direct3D up to 10.1; the clock adjusts itself, up to 852 MHz. All of our own tests pass, games have hardly been tried. The source is here; systems made by the flash tool do not have this driver yet |
| 🚧 | Internal storage | Read only |
| 🚧 | x86 programs | Through [x86run](x86run), written for this project; opens some programs, with stutter and crashes |
| 🧪 | CPU frequency scaling, USB host, faster charging | Written, never tried on the tablet |
| ❌ | Camera, Bluetooth | No drivers |

✅ works　🚧 works in part　🧪 not tried on the tablet　❌ missing

## How it starts

```mermaid
flowchart LR
    A["Power on"] --> B{"Boot menu"}
    B -->|"no key for 5 s"| C["Android"]
    B -->|"Windows"| D["UEFI firmware"]
    P["Computer: fastboot boot"] -->|"one time"| D
    D --> E["Wake all four cores"]
    E --> F["Windows on the memory card"]
    F --> G["Drivers of this project"]
```

The firmware is based on [U-Boot](https://www.u-boot.org/) and runs after Xiaomi's own boot loader. It can be started once with `fastboot boot`, which changes nothing on the tablet, or be flashed to the boot partition together with a menu.

## Download

The [release page](https://github.com/XiaoMeow-1145/Mocha-UEFI/releases) has the **flash tool** for Windows (10 version 1703 or later, 64-bit) and Linux. It makes a system for the tablet out of your own Windows image, writes it to a memory card and reads every file back. Its window is in Chinese.

> [!WARNING]
> **Use v0.2.3 or later.** Cards written with v0.2.2 or earlier stop with a blue screen at every start (`SYSTEM_THREAD_EXCEPTION_NOT_HANDLED`, first parameter `0xC0000094`). The size of the card has nothing to do with it. Such a card need not be written again: `mocha-bluescreen-patch.zip` on the release page exchanges the one file that is wrong.
>
> The new version was checked on a computer and **has not been started on a tablet yet**. Try it with an empty card, and please report what happens.

You need:

- a Mi Pad 1, and a memory card of 16 GB or more. **The card is erased.**
- a Windows image: Windows 10 **ARM32**, version **10.0.15035**, Enterprise, en-US, not modified. The tool takes `sources/install.wim`. Microsoft never released this version, so it is **not provided here, and there is no link**. The tool says at once whether an image fits and what is wrong if it does not.
- optional, for Wi-Fi: Xiaomi's official system package (zip) **V9.2.4.0.KXFCNEK**. The tool takes the firmware of the Wi-Fi chip out of it.
- `fastboot`, from Google's [Android SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools).

Then:

1. Open the tool, choose the image, and let it make the system package. Keep that package to yourself: Microsoft's files are in it.
2. Write it to the card.
3. Switch the tablet off, put the card in, unplug the cable, and hold volume down and power until fastboot shows. Connect the computer and run, in the folder of the tool:

   ```bash
   fastboot boot 平板固件/带无线-从电脑临时启动.img
   ```

The first start takes long and restarts in between. **Every restart goes back to Android**; run the command again to let Windows go on. The command changes nothing on the tablet.

## Build

GitHub builds every push; the results are on the [Actions](../../actions) page.

| Part | Command |
| --- | --- |
| Flash tool for Windows | `flash-tool\windows\build.cmd` (uses the compiler that comes with Windows) |
| Base UEFI firmware | `make -j4 mocha` (packages: see the [workflow](.github/workflows/build.yml)) |
| Programs for the tablet | `python3 github/ci/programs.py out` (clang-18, lld-18, llvm-18) |

The latest firmware and the Windows drivers **cannot be built from this repository alone**. Their scripts need Microsoft's driver kit, vendor firmware and files from the author's computer.

## Source

| Folder | Contents |
| --- | --- |
| [`flash-tool/`](flash-tool) | Flash tool |
| [`patches/`](patches) and the top folder | Base UEFI firmware |
| [`triad-r7/`](triad-r7) | Every later step, one folder each |
| [`wifi/`](wifi) [`wifi-ndis/`](wifi-ndis) [`touch/`](touch) [`audio-windows/`](audio-windows) | First parts of the Wi-Fi, touch and sound drivers |
| [`control-center/`](control-center) | Device manager for the tablet |
| [`x86run/`](x86run) | Runs x86 programs on ARM32 Windows |

To find a driver, start with [docs/SOURCES.md](docs/SOURCES.md) (Chinese, but the table is easy to follow).

## Contributing

Issues and pull requests are welcome, in Chinese or English. Help is needed most with Direct3D 11.0 and games on the GPU, Wi-Fi signal and stability, and the camera and Bluetooth.
Please do not ask for or share Windows images. Remove serial numbers, network names and account names from logs before posting them.

## License

[MIT](LICENSE). Files that say GPL-2.0 at the top are under GPL-2.0; they are based on U-Boot and Linux.
Not affiliated with Xiaomi, Microsoft or NVIDIA. Use at your own risk.
