/* Standalone secondary table. Install after successful mocha_wifi_prepare(). */
DefinitionBlock ("", "SSDT", 2, "XIAOMI", "MOCHWIFI", 1)
{
    Scope (\_SB)
    {
        Device (SDC1)
        {
            Name (_HID, "MOCH0001")
            Name (_UID, One)
            Name (_STA, 0x0F)
            Name (_CRS, ResourceTemplate () {
                Memory32Fixed (ReadWrite, 0x700B0000, 0x200)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { 46 }
            })

            /* Register aliases are per-port, per-pin write-masked (bit+8 enables bit). */
            OperationRegion (PXOU, SystemMemory, 0x6000D52C, 4)
            Field (PXOU, DWordAcc, NoLock, Preserve) { , 7, WLEN, 1 }
            OperationRegion (PXMW, SystemMemory, 0x6000D5AC, 4)
            Field (PXMW, DWordAcc, NoLock, WriteAsZeros) { PXWR, 32 }
            OperationRegion (PUIN, SystemMemory, 0x6000D530, 4)
            Field (PUIN, DWordAcc, NoLock, Preserve) { , 5, WOWI, 1 }
            Method (MWOW, 0) { Return (WOWI) }
            Method (WPWR, 1, Serialized)
            {
                If (WLEN != Arg0) {
                    If (Arg0) { PXWR = 0x8080 } Else { PXWR = 0x8000 }
                    Sleep (100)
                }
            }
            Method (_PS0, 0, Serialized) { WPWR (One) }
            Method (_PS3, 0, Serialized) { WPWR (Zero) }

            OperationRegion (CSRC, SystemMemory, 0x60006150, 4)
            Field (CSRC, DWordAcc, NoLock, Preserve) { SCLK, 32 }
            Method (MCKH, 0) {
                Local0 = SCLK
                If ((Local0 >> 29) != Zero) { Return (Zero) }
                Return (Divide (816000000, ((Local0 & 0xFF) + 2)))
            }
            Device (WFN1)
            {
                Name (_ADR, One)   /* Slot zero, function one. */
                Name (_RMV, Zero)
                Method (MWOW, 0) { Return (^^MWOW ()) }
                /* PU5 is GPIO 20 * 8 + 5. Wake variant requires a started GPI0. */
#ifdef MOCHA_WIFI_GPIO_WAKE
                Name (_CRS, ResourceTemplate () {
                    GpioInt (Level, ActiveHigh, SharedAndWake, PullUp, 0,
                             "\\_SB.GPI0", 0, ResourceConsumer) { 165 }
                })
#endif
            }
            Device (WFN2)
            {
                Name (_ADR, 2)
                Name (_RMV, Zero)
            }
        }
    }
}
