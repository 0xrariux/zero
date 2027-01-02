/* SPDX-License-Identifier: GPL-3.0-only */
/* Closed function graph for inspection only. No entry point. */
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
  . = 0x40200000;
  .text : ALIGN(4) { *(.text) } :code
  /DISCARD/ : { *(.comment) *(.note.GNU-stack) }
}
