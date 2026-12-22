OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); }
SECTIONS
{
  . = 0x1000; /* PE .text RVA, not an address on the target. */
  .text : { KEEP(*(.entry)) *(.text .text.*) *(.rodata .rodata.*) } :text
  .forbidden : { *(.data .data.* .bss .bss.* COMMON .got .got.* .plt .iplt .igot.* .rel.iplt) }
  ASSERT(SIZEOF(.forbidden) == 0, "unexpected writable data or import")
  /DISCARD/ : { *(.comment .note.GNU-stack .ARM.attributes) }
}
