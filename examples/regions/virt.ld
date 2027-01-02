/* SPDX-License-Identifier: GPL-3.0-only */
/* A single RX load. Reserved ranges have no file contents or zero fills. */
ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
  __ram_base = ABSOLUTE(0x40000000);
  __ram_end = ABSOLUTE(0x48000000);
  __stack_bottom = ABSOLUTE(0x40400000);
  __stack_top = ABSOLUTE(0x40404000);
  __input_start = ABSOLUTE(0x40600000);
  __input_end = ABSOLUTE(0x406000f0);
  __pl011 = ABSOLUTE(0x09000000);
  . = 0x40200000;
  .text : ALIGN(4) { *(.text) } :code
  ASSERT(. <= __stack_bottom, "text overlaps reserved stack")
  /DISCARD/ : { *(.comment) *(.note.GNU-stack) }
}
