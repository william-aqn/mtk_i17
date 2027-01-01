/* Application-only model. Nothing here changes the phone's startup code. */
ENTRY(maxbot_open)
SECTIONS {
    .app 0x100cfd00 : {
        *(.text.events)
        *(EXCLUDE_FILE (maxbot_ui.o school.o accounts.o access*.o) .text .text.*)
        *(EXCLUDE_FILE (maxbot_ui.o school.o accounts.o access*.o) .rodata .rodata.*)
        . = 0x100d02b4;
        *(.seed)
        /* This address preserves the packed length of UI+0xe7b80. */
        . = 0x100d0400;
        *(.apn.entry)
        accounts.o(.text .text.* .rodata .rodata.*)
        . = ALIGN(4);
        v315_ps_start = .;
        accounts.o(.ps.catalog)
        v315_ps_end = .;
    }
    .access 0x100fc000 : {
        *(.access.entry)
        access*.o(.text .text.* .rodata .rodata.*)
    }
    ASSERT(SIZEOF(.access) <= 0x6a04, "Access rules overlap the menu or translations")
    .school 0x1010a100 : { school.o(.text .text.* .rodata .rodata.*) }
    ASSERT(SIZEOF(.school) <= 0xe10, "Schedule exceeds language padding")
    .extra 0x1019cca0 : {
        maxbot_ui.o(.text .text.* .rodata .rodata.*)
    }
    ASSERT(SIZEOF(.extra) <= 0x1280, "MAX Bot exceeds extension budget")
    .mutable : { *(.data .data.* .bss .bss.* COMMON) }
    ASSERT(SIZEOF(.mutable) == 0, "Application cannot claim unallocated RAM")
    ASSERT(SIZEOF(.app) <= 0xAD4, "Application exceeds original resource budget")
    /DISCARD/ : { *(.ARM.exidx* .ARM.extab* .comment .note*) }
}
