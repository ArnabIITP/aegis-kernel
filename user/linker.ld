OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

/*
 * Standalone user-space ELF. This linker script is independent of
 * kernel/linker.ld and places all PT_LOAD segments in the M2-D ELF window.
 * Explicit page-separated PHDRs enforce RX / R-NX / RW-NX (W^X).
 */
PHDRS {
    text     PT_LOAD     FLAGS(5); /* R-X */
    rodata   PT_LOAD     FLAGS(4); /* R-- */
    data     PT_LOAD     FLAGS(6); /* RW- */
    gnu_stack PT_GNU_STACK FLAGS(6); /* RW-, never executable */
}

SECTIONS {
    . = 0x00400000;

    .text ALIGN(0x1000) : {
        KEEP(*(.text._start))
        *(.text .text.*)
    } :text

    .rodata ALIGN(0x1000) : {
        *(.rodata .rodata.*)
    } :rodata

    .data ALIGN(0x1000) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(16) (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
    }
}
