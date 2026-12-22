/* Offline namespace fixture. Zero is unconditional; no enable or I/O methods. */
DefinitionBlock ("", "SSDT", 2, "MOCHAL", "GK20ALAB", 1)
{
    Scope (\_SB)
    {
        Device (G20A)
        {
            Name (_HID, "MOCH0016")
            Name (_UID, Zero)
            Name (_STA, Zero)
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x57000000, 0x01000000)
                Memory32Fixed (ReadWrite, 0x58000000, 0x01000000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) {189}
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) {190}
            })
        }
    }
}
