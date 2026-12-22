/* Offline namespace fixture: present GK20A node for the R7 resource gate.
 * _STA = 0x0F so the resource-only driver candidate can bind. Two 16 MiB
 * read/write 32-bit windows and two level/active-high exclusive GSIs (189
 * stall, 190 non-stall) are the exact stage-1 contract. Not hardware proof.
 */
DefinitionBlock ("", "SSDT", 2, "MOCHAL", "GK20APRS", 1)
{
    Scope (\_SB)
    {
        Device (G20A)
        {
            Name (_HID, "MOCH0016")
            Name (_UID, Zero)
            Name (_STA, 0x0F)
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
