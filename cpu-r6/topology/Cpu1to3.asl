/* CPU1..CPU3 processor devices appended to the board DSDT body only when the
 * three APs produced independent witnesses. CPU0 already exists in the board
 * body; these mirror it so Windows has an ACPI0007 object per online GICC.
 */
DefinitionBlock ("", "SSDT", 2, "MOCHAL", "CPU1TO3", 1)
{
    Scope (\_SB)
    {
        Device (CPU1)
        {
            Name (_HID, "ACPI0007")
            Name (_UID, 1)
        }
        Device (CPU2)
        {
            Name (_HID, "ACPI0007")
            Name (_UID, 2)
        }
        Device (CPU3)
        {
            Name (_HID, "ACPI0007")
            Name (_UID, 3)
        }
    }
}
