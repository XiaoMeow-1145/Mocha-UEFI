// Offline compiler fixture. This table is never installed or loaded.
DefinitionBlock ("", "SSDT", 2, "MOCHA", "WIRETEST", 1)
{
    Name (WIRE, ResourceTemplate ()
    {
        I2cSerialBusV2 (0x0058, ControllerInitiated, 400000,
            AddressingMode7Bit, "\\_SB.I2C5", 0, ResourceConsumer, , Exclusive)
    })
}
