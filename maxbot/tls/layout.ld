/* V315 ROM only. All writable state is relative to the per-call R9 base. */
ENTRY(max_execute)
SECTIONS {
  .text 0x100daa20 : {
    KEEP(*(.mx.entry))
    *(.text .text.*)
    *(.rodata .rodata.*)
    . = ALIGN(4);
  }
  .bss 0x0 (NOLOAD) : { *(.bss .bss.* COMMON) }
  .data : { *(.data .data.*) }
  ASSERT(SIZEOF(.bss) <= 1024, "Missing workspace")
  ASSERT(SIZEOF(.data) == 0, "Initialized private data is not supported")
  ASSERT(SIZEOF(.text) <= 0x215e0, "Overflow of V315 resource area")
  /DISCARD/ : { *(.ARM.exidx* .ARM.extab* .comment .note*) }
}
