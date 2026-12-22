/* Model only. CPU0 belongs to the unmodified desktop DSDT. */
DefinitionBlock ("", "SSDT", 2, "MOCHA", "APMODEL", 1)
{
    Scope (\_SB)
    {
        Device (CPU1) { Name (_HID, "ACPI0007") Name (_UID, One) }
        Device (CPU2) { Name (_HID, "ACPI0007") Name (_UID, 2) }
        Device (CPU3) { Name (_HID, "ACPI0007") Name (_UID, 3) }
    }
}
