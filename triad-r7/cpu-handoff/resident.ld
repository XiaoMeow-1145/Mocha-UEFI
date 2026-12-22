/* Only the firmware-private half of ONE ACPI PP page contains these sections.
 * Even local cross-section branches must be resolved by ld before copying. */
OUTPUT_ARCH(arm)
ENTRY(resident_enter)
SECTIONS {
    .park 0x800 : { KEEP(*(.text.resident_park)) }
    .enter 0xb00 : { KEEP(*(.text.resident_enter)) }
    .late 0xc00 : { KEEP(*(.text.tegra_late)) }
    /DISCARD/ : { *(.comment) *(.note*) }
}
ASSERT(resident_park == 0x800 && SIZEOF(.park) <= 0x300, "parking code overlaps entry")
ASSERT(resident_enter == 0xb00 && SIZEOF(.enter) <= 0x100, "entry overlaps late code")
ASSERT(mocha_late == 0xc00 && mocha_late_end <= 0xf00, "late code overlaps descriptor")
