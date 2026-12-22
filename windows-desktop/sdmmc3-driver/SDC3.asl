/* The SSDT exercises the standalone slot. The firmware DSDT also publishes its boot CPU. */
#ifdef MOCHA_SD_DSDT
DefinitionBlock ("", "DSDT", 2, "XIAOMI", "MOCHASD3", 1)
#else
DefinitionBlock ("", "SSDT", 2, "MOCHA", "SDMMC3", 1)
#endif
{
    Scope (\_SB)
    {
        #ifdef MOCHA_SD_DSDT
        Device (CPU0)
        {
            Name (_HID, "ACPI0007")
            Name (_UID, Zero)
        }
        #endif
        Device (SDC3)
        {
            Name (_HID, "MOCH0003")
            Name (_CID, EisaId ("PNP0D40"))
            Name (_UID, 3)
            Name (_STA, 0x0F)
            Name (_DSD, Package () {
                ToUUID ("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
                Package () { Package () { "compatible", "nvidia,tegra124-sdhci" } }
            })
            Name (_CRS, ResourceTemplate () {
                Memory32Fixed (ReadWrite, 0x700B0400, 0x200)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { 51 }
            })
            /* PV2 is active high with the firmware pin-muxed as a GPIO input. */
            OperationRegion (GPV2, SystemMemory, 0x6000D504, 0x34)
            Field (GPV2, DWordAcc, NoLock, Preserve) {
                GCNF, 32, Offset (0x10), GOEN, 32, Offset (0x30), GINP, 32
            }
            Method (MCDS, 0, NotSerialized)
            {
                If (((GCNF & 4) == Zero) || ((GOEN & 4) != Zero)) { Return (2) }
                Return ((GINP >> 2) & One)
            }
            OperationRegion (CARS, SystemMemory, 0x600061BC, 4)
            Field (CARS, DWordAcc, NoLock, Preserve) { S3CK, 32 }
            Method (MCKH, 0, NotSerialized)
            {
                Local0 = S3CK
                If ((Local0 >> 29) != Zero) { Return (Zero) }
                /* PLLP is 408 MHz. The low eight bits are a U7.1 divider. */
                Return (Divide (816000000, ((Local0 & 0xFF) + 2)))
            }
        }
    }
}
