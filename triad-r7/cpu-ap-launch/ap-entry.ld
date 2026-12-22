/* ap-entry.S is copied to the boot CPU's parking page +0x800; it must be
 * position independent and fit the firmware half of that page. */
OUTPUT_ARCH(arm)
ENTRY(mocha_ap_entry)
SECTIONS {
    .entry 0 : { KEEP(*(.text.ap_entry)) }
    /DISCARD/ : { *(.comment) *(.note*) }
}
ASSERT(mocha_ap_entry == 0 && mocha_ap_entry_end <= 0x800, "entry must fit the firmware half")
ASSERT(mocha_ap_pages + 12 == mocha_ap_entry_end, "page table must end the image")
