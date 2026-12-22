# Xiaomi Mi Pad (Mocha) touch transport for ARM Windows PE

The board and protocol checks below ran on 2026-11-29 against the Mocha U-Boot 2025.10 build. The Windows driver inventory comes from Windows PE ARM 10.0.17763.1.

The board profile gives firmware exclusive ownership of Tegra124 I²C4. U-Boot prepares the rail, pads and controller while boot services are available. The decoder identifies one supported digitizer and seals its address. Windows reads a 24-byte contact record through an EFI runtime variable. The same record can feed a Windows KMDF/VHF touch source. Hardware identification, on-panel coordinates and delivery through Windows input still require a physical Mocha. [Board profile and EFI contract](../touch-efi/README.md)

## Board resources

Xiaomi's Mocha-specific DTS includes the E1736 PMIC and E1780 pinmux. Its board initializer registers **both** touch addresses on Linux adapter 3. These registrations describe candidate panel populations. The decoder distinguishes them from device responses on each boot. [Mocha DTS](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-mocha.dts#L3-L30) · [Board registrations](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/mach-tegra/board-ardbeg.c#L1190-L1236)

| Resource | Value used by the board profile | Evidence |
|---|---|---|
| Digitizer | Synaptics S7040/RMI at 7-bit `0x20`, or Atmel maXTouch at `0x4a`. S7040 board data specifies 1536 × 2048, no axis swap or flips. The OEM mXT HID envelope uses VID `03eb` and PID `214f`. | [S7040](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/mach-tegra/board-ardbeg.c#L1040-L1102) · [maXTouch](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/mach-tegra/board-ardbeg.c#L1190-L1207) |
| I²C4 | MMIO `0x7000c700`, length `0x100`. GIC SPI 120, level high (GSI 152). CAR clock/reset 103. DMA request 26. This driver polls the eight-word FIFOs and leaves the master IRQ masked. The board requests 400 kHz and an always-on clock. | [Tegra124 SoC tree](../.deps/sources/u-boot-2025.10/arch/arm/dts/tegra124.dtsi#L466-L478) · [Board frequency](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-mocha.dts#L27-L30) |
| I²C pads | DDC_SCL PV4 and DDC_SDA PV5. Pinmux registers `0x70003114` and `0x70003118`. Function I²C4, input enabled, normal pull and tristate, GPIO CNF clear. | [Board pinmux](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pinmux-e1780-1100-a02.dtsi#L595-L609) · [Pad registers](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/drivers/pinctrl/pinctrl-tegra124.c#L3102-L3103) |
| Reset and IRQ | PK4 (GPIO 84), active-low output, SAFE/GMI, pad `0x700031e0`. PR7 (GPIO 143), active-low input, pull-up, SAFE/RSVD2, pad `0x700032d8`. PR7 reads GPIO_IN at `0x6000d434` bit 7. Both OEM platform records specify `power_gpio = -1`. The PK1 definition alone does not assign power control. | [Reset pad](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pinmux-e1780-1100-a02.dtsi#L788-L794) · [IRQ pad](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pinmux-e1780-1100-a02.dtsi#L924-L930) |
| Power | TPS65913, 7-bit `0x58` on I²C5. LDO3 `vdd-touch` at 3.3 V uses control `0x54` and voltage selector `0x55[5:0] = 49`. SMPS10_OUT2 supplies the LDO input. The OEM consumer list names `3-004a` and `spi0.0`. S7040 board data requests the same regulator by name. | [Supply wiring](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pmic-e1736-1000-a00.dtsi#L185-L194) · [LDO3 consumers](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pmic-e1736-1000-a00.dtsi#L557-L573) |

## Initialization and runtime ownership

1. The firmware owner reserves PV4, PV5, PK4 and PR7 through U-Boot device model. It masks the four GPIO interrupts, switches DDC from GPIO to I²C4 when needed and verifies direction, mux and input-enable readbacks. A conflicting owner or locked incompatible pad terminates the handoff. On abort each claimed pin recovers its original pad fields, GPIO function, output latch, direction and interrupt enable. The control DT disables the generic I²C4 device and records the GPIO, clock and reset phandles. [Control DT](mocha_touch_platform.dtsi) · [Resource validation and handoff](mocha_touch_platform.c#L138)
2. Boot asserts active-low PK4 and checks its latch. A live 3.3 V LDO3 can be retained immediately. For cold power, firmware selects the OEM 5 V SMPS10_OUT2 boost using bits 3 and 2 of register `0x3c`, then sets LDO3 to 3.3 V and enables it. It checks LDO3 status after 160 ms. An externally selected bypass that would require changing the boost state stops initialization. Cleanup reverses changes to the LDO enable, voltage and parent in that order. After at least 20 ms of reset, firmware releases PK4, checks the latch and waits 200 ms before sampling active-low PR7/CHG, allowing up to 1 s after release. [Power sequencing](mocha_touch_platform.c#L228) · [Board voltage limits](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pmic-e1736-1000-a00.dtsi#L432-L444) · [Palmas enable and voltage masks](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/drivers/regulator/palmas-regulator.c#L1415-L1435) · [OEM CHG wait](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/drivers/input/touchscreen/atmel_mxt_ts.c#L4631-L4655)
3. Firmware obtains clock/reset ID 103, selects PLLP with mux bits `[31:29]` and computes the 16-bit integer CAR divider at `CAR+0x3c4`. For PLLP in Hz, `D = ceil(PLLP / 83,200,000) − 1` and `SCL = PLLP / (D + 1) / (8 × 26)`. After reset, boot sets packet configuration `0x2c00` and the fast-clock divider `0x00190002`, flushes the FIFOs and commits the T124 master shadow at offset `0x8c`. Register, gate and idle readbacks precede transfers. [Controller initialization](mocha_touch_platform.c#L325) · [OEM clock definition](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/mach-tegra/tegra12_clocks.c#L7978-L7983) · [OEM packet engine](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/drivers/i2c/busses/i2c-tegra.c#L624-L701)
4. Boot probes the two fixed addresses and seals a single verified candidate. For S7040, F01 firmware CRC completion has a 100 ms deadline with 20 ms polling and a fresh function table scan. The decoder reads back F01 configuration, F11/F12 interrupt masks and the F12 report format. At runtime it uses F01 interrupt status to dispatch touch reports. With F12 Data15 present it reads through the highest active or previously reported slot so a lift remains visible. For maXTouch, discovery verifies the object table and information CRC. Native and OEM HID envelopes can wake a sleeping T7 before sealing. [Decoder](../touch/mocha_touch_decoder.c) · [OEM CRC handling](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/drivers/input/touchscreen/synaptics_dsx/synaptics_dsx_core.c#L1833-L1866) · [OEM Data15](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/drivers/input/touchscreen/synaptics_dsx/synaptics_dsx_core.c#L783-L826)
5. The resident transport polls PR7 and uses the sealed address. Reads are bounded at 80 bytes. The complete transaction has a 10 ms architected-counter deadline and a 100,000-iteration bound. Runtime checks the clock gate/reset/source before touching I²C registers. A transfer fault disables the transport until reboot. The EFI caller serializes a full poll, including RMI page selection. Only the EFI record crosses the OS boundary. [Runtime packet engine](mocha_touch_packet.c#L102-L189) · [Sample serialization](../touch-efi/overlay/mocha_touch.c)

Boot registers three spans before the final EFI memory map. EFI maps whole pages and verifies unique coverage of each complete span during virtual-address conversion. A missing, conflicting or truncated mapping disables the reader. PMIC and pinmux setup and I²C master shadow loading finish before runtime. [Register constants](mocha_touch_hw.h) · [MMIO conversion](../touch-efi/overlay/mocha_touch_map.c)

| Runtime span | Length | Access by the touch transport |
|---|---:|---|
| `0x60006358` | `0x70` | Read CAR reset, gate and source |
| `0x6000d434` | `4` | Read PR7 input |
| `0x7000c700` | `0x70` | Check state and move packet data through I²C4 FIFOs |

Windows reads `MochaTouchState` under vendor GUID `{885735A1-B302-48D0-8920-4D4F43485450}`. The little-endian record carries `MTCH`, version 1, size 24, source, flags, sequence, x, y, inclusive maxX/maxY and a zero reserved field. Fresh reports, including a lift, advance the sequence. A transfer fault clears trust. The optional ACPI source device uses `MCHA0001` for KMDF/VHF and publishes after a successful hardware probe. [EFI wire format](../touch-efi/README.md) · [ACPI source device](../touch-efi/overlay/mocha_touch_source.asl)

The Windows client logs Win32 error 203 when its named state read reports a missing variable. Firmware with the diagnostic interface also exposes `MochaTouchDiag` under the same GUID. Its status, boot stage and signed error distinguish a failed platform operation, unsuccessful decoder discovery, and loss of runtime MMIO after a committed virtual map. After a successful probe, `EFI_NOT_READY` means the first valid sample is pending or a poll holds the lock. If both named reads give 203, the Windows result alone leaves the firmware image and HAL variable path unresolved. [Boot stages](mocha_touch_platform.h#L4) · [EFI diagnostic record](../touch-efi/README.md#diagnose-windows-error-203)

## Windows controller driver assessment

The inspected en-US ARM Windows PE index 1 identifies itself as 17763.1, created 2018-09-15. Its WIM was 184,390,066 bytes with SHA-256 `fcdca3fbf4fba55ad2c1c910efb7787a3a1173015bdf73d84fa1436be051e0b9`. Its active driver inventory includes SpbCx, HID-over-I²C, VHF, KMDF, the WDF loader and WMI-ACPI. The active System32 WBEM tree lacks Winmgmt and WmiPrvSE. [Reproducible WIM audit](audit_winpe.py)

A search of all 370 active and DriverStore INF copies found NVIDIA T30/T40 SD host IDs `NVDA0112` and `NVDA0212`, USB EHCI IDs `TEGRA2_USBHC` and `NVD_USBEHCI`, and HAL, machine and errata entries. HID-over-I²C matches `ACPI\PNP0C50`. Neither this inventory nor the Microsoft Update Catalog search identified a signed Tegra124 SPB controller driver. SpbCx requires a controller driver to service register transactions. [Microsoft SPB controller drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/spb/spb-controller-drivers) · [Catalog search](https://www.catalog.update.microsoft.com/Search.aspx?q=NVIDIA%20Tegra%20I2C)

Surface-generation T114 firmware would need independent controller and power compatibility evidence. Linux describes T114 without the master config-load register and T124 with it. The ACPI matches `NVDA0101`, `NVDA0201` and `NVDA0301` in that driver identify Tegra210, 186 and 194 respectively. Mocha's firmware-owned I²C4 path uses the stated T124 resources directly. [Controller generation differences](https://github.com/torvalds/linux/blob/v6.12/drivers/i2c/busses/i2c-tegra.c#L1507-L1554) · [ACPI matches](https://github.com/torvalds/linux/blob/v6.12/drivers/i2c/busses/i2c-tegra.c#L1957-L1962)

## Reproduce the host checks

Run from the workspace root with the configured Mocha U-Boot tree, GCC toolchain and wimlib in the local dependency cache. The firmware verifier also accepts `MOCHA_UBOOT_SRC` and `MOCHA_UBOOT_BUILD`. For the full board firmware, use the board staging and configuration commands from the EFI overlay. [Verifier](verify_platform.py) · [Full board build](../touch-efi/README.md)

```sh
python3 -B mocha-uefi/touch-platform/verify_platform.py
python3 -B mocha-uefi/touch-platform/audit_winpe.py \
  mocha-uefi/.deps/windows-media/adk-1809/media-trees.ivkqtU/complete/sources/boot.wim
```

The host packet model exercises repeated-START reads, 80-byte streaming, raw HID reads, discovery commands, sealed addresses, IRQ sampling and rejection of a changed clock mux. Tests run the production board entry point with cold DDC GPIOs, active-low reset and CHG, cold and live regulator states, ignored pin writes, conflicting owners and partial PMIC writes. They verify pin and supply rollback after each failure. The ARM verifier compiled and linked the decoder, platform and EFI map objects and checked the compiled four-pin device tree. The packet object had 1,492 bytes of resident text, 24 bytes of resident data and nine runtime relocations. [Packet tests](tests/test_packet.c) · [Boot tests](tests/test_boot.c) · [Verifier](verify_platform.py)

## ARM32 WDK and native driver build

Microsoft pairs the Windows 10 1809 WDK with Visual Studio 2017. The RS5 Enterprise WDK provides SDK/WDK 10.0.17763.0 paths, KMDF 1.27 and MSVC 14.15.26726, including the HostX64/ARM compiler and linker. A Windows build can launch the EWDK build environment and build the driver project with `/p:Configuration=Release /p:Platform=ARM`. An installable package requires a catalog and signatures accepted by the target Windows kernel policy. [Legacy WDK downloads](https://learn.microsoft.com/en-us/windows-hardware/drivers/legacy-wdk-downloads) · [KMDF version history](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/kmdf-version-history) · [Microsoft EWDK distribution](https://go.microsoft.com/fwlink/?linkid=2070246&clcid=0x409)

The staging tool reads selected UDF extents from Microsoft's 13,675,290,624-byte EWDK ISO using HTTPS range requests. It preserves the original header, library and compiler bytes in the local cache. The result contains 858 files totaling 55,618,597 bytes. The recorded full staging run transferred 70,702,964 bytes in 66 requests. The verifier checks the manifest SHA-256 `f50c9fdf176e25570b0ef351a6f14d74f4beeaec692c966f02cd13740d46d28f` and every input digest. [Staging tool](stage_wdk_rs5.py) · [Cache manifest](../.deps/wdk-rs5/manifest.json)

```sh
# On a fresh workspace, retrieve the matching Microsoft inputs.
python3 -B mocha-uefi/touch-platform/stage_wdk_rs5.py
# On a staged workspace, build the temporary KMDF/VHF probe.
python3 -B mocha-uefi/touch-platform/verify_wdk.py
```

Under `mocha-uefi/.deps/wdk-rs5`, the build uses `Include/10.0.17763.0/{km,km/crt,shared}`, `Include/wdf/kmdf/1.27`, `Lib/10.0.17763.0/km/arm`, `Lib/wdf/kmdf/arm/1.27` and `VC/14.15.26726`. This includes the real ARM kernel, VHF, WDF entry/loader, stack-cookie and CFG support libraries. The verifier independently compiles the official headers with Clang 18, then compiles and links with the Microsoft ARM tools under a private Wine prefix. To use the helper for other driver sources, call `verified_inputs()`, then `build_with_msvc(temp, sources, image)` with a fresh temporary directory and absolute source and output paths. [MSVC helper and flags](verify_wdk.py)

The probe produced a 12,800-byte ARMNT (machine `0x01c4`) PE32 native image with imports from WDFLDR.SYS, ntoskrnl.exe and HAL.dll. MSVC used `/kernel /GS /guard:cf` and the linker enabled dynamic base, NX compatibility, CFG and integrity checking. The test probe returns `STATUS_NOT_SUPPORTED` from DriverEntry. The physical acceptance evidence still needed is a unique on-device identity, a fresh trusted press and lift across the Windows virtual map, and Windows input from the policy-accepted VHF package.

## Unsigned catalog for the ARM32 loading trial

The flat trial package contains the parent-selected INF, the 19,968-byte ARMNT driver and a 794-byte unsigned Microsoft catalog. RS5 MakeCat returned success and reported both SHA-256 member hashes. An independent decoder verified each filename, the flat INF and PE image hash algorithms, the SHA-1 compatibility entries and the empty PKCS#7 signer set. [Trial INF](../.deps/wdk-rs5-catalog-trial/MochaTouchVhf.inf) · [Trial driver](../.deps/wdk-rs5-catalog-trial/MochaTouchVhf.sys) · [Unsigned trial catalog](../.deps/wdk-rs5-catalog-trial/MochaTouchVhf.cat)

| Trial artifact | File SHA-256 | Catalog member SHA-256 |
|---|---|---|
| INF | `e060cae8d99df1dd48f073389eefef297daf3576e1b81f5756187ffbd7675411` | Same as file |
| ARMNT driver | `c08567bcf95b0ea03580cd5165e617dbc328456170c6e3bdc6128d75e694ae07` | `e9893943345070e246af47cc305c1e73baaf9004884946e2fb2df77eb4332d99` |
| Unsigned catalog | `8ceb817118bd3aa8aa85f3842493299ab96d3d788182c4a4d4e83a934d3d5319` | Contains the two members above |

The 17763 Inf2Cat 3.3.0.0 executable rejected `10_RS5_ARM` and `10_ARM` with exit code 255 and `Operating systems parameter invalid.` Its RS5 target table contains x86, x64 and ARM64. Its Windows 8.1 ARM32 profile `6_3_ARM` completed the INF signability checks with zero errors or warnings. That result covers the older profile. Microsoft prescribes Inf2Cat for INF-installed PnP packages and documents MakeCat for manually inventoried files. The trial therefore uses a two-member MakeCat definition with no claimed OS profile. Trust and driver loading are measured by the independent normal-policy Windows trial. [Inf2Cat targets](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/inf2cat) · [Microsoft catalog creation guidance](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-makecat-to-create-a-catalog-file) · [MakeCat syntax](https://learn.microsoft.com/en-us/windows/win32/seccrypto/makecat)

On Windows, place the two trial inputs and the catalog definition together, name the inputs `MochaTouchVhf.inf` and `MochaTouchVhf.sys` and run the matching x64 host utility from that directory. [Catalog definition](MochaTouchVhf.cdf)

```bat
makecat.exe -v -r -o members.txt MochaTouchVhf.cdf
```

On this Linux host, Wine 11.18's built-in CDF and catalog-attribute APIs are stubs. The tested command uses the genuine Microsoft 17763 Wintrust and subject interface packages, plus the 17763.1 x64 Crypt32 and ASN.1 DLLs from Microsoft's public symbol server, in a private tool directory and Wine prefix. The staging script pins 35 EWDK files totaling 5,775,953 bytes and both Windows runtime files. The catalog generation script verifies the resulting CTL before publishing the flat package. [Tool staging and provenance](stage_catalog_tools.py) · [Generation and member validation](catalog_trial.py)

```sh
python3 -B mocha-uefi/touch-platform/stage_catalog_tools.py --direct
python3 -B mocha-uefi/touch-platform/catalog_trial.py \
  --inf mocha-uefi/touch/vhf/MochaTouchVhf.inf \
  --sys mocha-uefi/.deps/MochaTouchVhf-trial.sys \
  --output mocha-uefi/.deps/wdk-rs5-catalog-trial
python3 -B mocha-uefi/touch-platform/catalog_trial.py \
  --check mocha-uefi/.deps/wdk-rs5-catalog-trial
```

Regenerating a catalog gives it a fresh CTL identifier and creation time. The member hashes stay tied to the supplied package bytes. The verifier rejects changed INF contents, changed driver image bytes and a truncated catalog. A driver rebuild can be cataloged in a fresh output directory.

