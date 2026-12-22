// SPDX-License-Identifier: GPL-2.0+
// Mocha USB1, installed only for a powered, initialized UTMI host handoff.
// K1 TRM DP-06905-001_v03p, sections 19.7 and 19.13. Offsets below
// are relative to the EHCI capability registers at USB1 + 0x100.
#define USB1_CAPS 0x7D000100

DefinitionBlock ("", "SSDT", 2, "U-BOOT", "MOCHUSB1", 1)
{
    Scope (\_SB)
    {
        Device (USB1)
        {
            Name (_HID, EisaId ("PNP0D20"))
            Name (_UID, Zero)
            Name (_HRV, 2)
            Name (_CCA, Zero) // Tegra124 legacy EHCI DMA requires cache maintenance.
            Name (_CRS, ResourceTemplate ()
            {
                // K1 USB1 ends at 0x7D0017FF. The sole host owns SPI 20 (GSI 52).
                Memory32Fixed (ReadWrite, USB1_CAPS, 0x1700)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { 52 }
            })

            OperationRegion (REGS, SystemMemory, USB1_CAPS, 0x073C)
            Field (REGS, DWordAcc, NoLock, Preserve)
            {
                Offset (0x30), UCMD, 32,  // USB1 + 0x130 USBCMD
                               USTS, 32,  // USB1 + 0x134 USBSTS
                Offset (0x54), TXFL, 32,  // USB1 + 0x154 TXFILLTUNING
                Offset (0xB4), HSPC, 32,  // USB1 + 0x1B4 HOSTPC1_DEVLC
                Offset (0xF8), UMOD, 32,  // USB1 + 0x1F8 USBMODE
                Offset (0x0300), SUSP, 32, // USB1 + 0x400 USB_SUSP_CTRL
                Offset (0x0708), XCV0, 32, // USB1 + 0x808 UTMIP_XCVR_CFG0
                Offset (0x0738), XCV1, 32  // USB1 + 0x838 UTMIP_XCVR_CFG1
            }

            // The generic _DSM signature expects an object on every path. Only
            // the Microsoft post-reset function deliberately falls through void.
#pragma disable 3115
#pragma disable 3107
            Method (_DSM, 4, Serialized)
            {
                If ((Arg0 != ToUUID ("ce2ee385-00e6-48cb-9f05-2edb927c4899")) ||
                    (Arg1 != Zero) || (Arg2 > One))
                {
                    Return (Buffer (One) { 0x00 })
                }
                If (Arg2 == Zero)
                {
                    Return (Buffer (One) { 0x03 })
                }

                // The PHY clock can take about 3.5 ms after reset (TRM 19.7.4.11).
                // Wait only while UTMI is enabled and released. The Tegra U-Boot
                // driver allows 100 ms. Only the wrapper is safe before AHB ungates.
                Local0 = SUSP
                Local1 = Timer + 1000000 // Timer ticks are 100 ns.
                While (((Local0 & 0x1800) == 0x1000) &&
                       ((Local0 & 0xC0) != 0xC0) && (Timer < Local1))
                {
                    Sleep (One)
                    Local0 = SUSP
                }
                Local1 = Zero
                If ((Local0 & 0x18C0) == 0x10C0)
                {
                    If ((UCMD & 0x03) == Zero) // Run/Stop and HCRESET both clear
                    {
                        // Firmware released all six transceiver power-down overrides.
                        // If any returned, configuring the pads requires a PHY reset.
                        Local1 = (((XCV0 & 0x00054000) | (XCV1 & 0x15)) == Zero)
                    }
                }
                If (Local1)
                {
                    Local0 = UMOD
                    If ((Local0 & 0x03) == Zero)
                    {
                        // CM is writable once after reset, from idle to host.
                        // Retain the defined host delay. SRT must stay zero.
                        UMOD = (Local0 & 0xFFFF0000) | 0x03
                        Local0 = UMOD
                    }
                    If ((Local0 & 0x03) == 0x03)
                    {
                        If (USTS & 0x1000) // HCHalted is meaningful in host mode
                        {
                            // Tegra124 selects parallel UTMI in HOSTPC1, away
                            // from the W1C, enable and reset bits in PORTSC.
                            Local0 = HSPC
                            If (Local0 & 0xF0000000)
                            {
                                HSPC = Local0 & 0x0FFFFFFF
                            }

                            // U-Boot's Tegra host and Linux ci_hdrc_tegra use 16
                            // FIFO bursts. Preserve scheduler overhead (bits 7:0).
                            // A tuning write can clear the hardware health counter.
                            Local0 = TXFL
                            If ((Local0 & 0x003F0000) != 0x00100000)
                            {
                                TXFL = (Local0 & 0xFF) | 0x00100000
                            }
                        }
                    }
                }
            }
        }
    }
}
