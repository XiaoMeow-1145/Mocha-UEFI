/* Standalone SSDT. The device body may also be included under the main _SB. */
DefinitionBlock ("", "SSDT", 2, "MOCHA", "SPEAKER", 1)
{
    Scope (\_SB)
    {
        Device (AUD0)
        {
            Name (_HID, "MOCH0002")
            Name (_UID, Zero)
            Name (_STA, 0x0F)
            Name (_CCA, Zero)
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x60006000, 0x00000500) // CAR
                Memory32Fixed (ReadWrite, 0x7000E5A8, 0x00000004) // PMC CLK_OUT_CNTRL
                Memory32Fixed (ReadWrite, 0x70003338, 0x00000018) // DAP1 and MCLK1 pads
                Memory32Fixed (ReadWrite, 0x700031A0, 0x00000008) // SDA/SCL PC5/4
                Memory32Fixed (ReadWrite, 0x6000D384, 0x00000004) // GPIO masked CNF N
                Memory32Fixed (ReadWrite, 0x6000D588, 0x00000004) // GPIO masked CNF W
                Memory32Fixed (ReadWrite, 0x6000D088, 0x00000004) // GPIO masked CNF C
                Memory32Fixed (ReadWrite, 0x7000C000, 0x00000090) // I2C1
                Memory32Fixed (ReadWrite, 0x60020000, 0x00000030) // APBDMA common
                Memory32Fixed (ReadWrite, 0x60021000, 0x00000028) // APBDMA CH0 only
                Memory32Fixed (ReadWrite, 0x70300000, 0x00000020) // APBIF0
                Memory32Fixed (ReadWrite, 0x70300810, 0x00000004) // XBAR I2S0 RX source
                Memory32Fixed (ReadWrite, 0x70301000, 0x00000068) // I2S0
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) {136}
            })
        }
    }
}
