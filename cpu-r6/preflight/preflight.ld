/* SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(_start)
PHDRS { image PT_LOAD FLAGS(5); stack PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x80a00000;
  .text : { KEEP(*(.text.start)) *(.text*) } :image
  .rodata : ALIGN(4) { *(.rodata*) } :image
  . = ALIGN(0x1000);
  .stack : { _stack_bottom = .; BYTE(0); . += 8191; _stack_top = .; } :stack
  _image_end = .;
  .forbidden : { *(.glue_7*) *(.vfp11_veneer) *(.v4_bx) *(.iplt) *(.rel.iplt) *(.igot.plt) } :NONE
  ASSERT(SIZEOF(.forbidden) == 0, "unexpected veneer or runtime relocation")
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) *(.note*) *(.ARM.attributes) }
  ASSERT(_image_end <= 0x80a10000, "payload exceeds audited 64-KiB window")
}
