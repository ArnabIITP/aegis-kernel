ENTRY(_start)

KERNEL_PHYS_BASE = 0x00100000;
KERNEL_VIRT_OFFSET = 0xFFFFFFFF80000000;

/*
 * Explicit ELF program headers — zero RWX PT_LOAD segments.
 * Static no_std kernel (ET_EXEC, zero dynamic relocations): .data.rel.ro/.got
 * relocations are fully resolved at link time and never written at runtime
 * (enforced under CR0.WP=1 and RO+NX page tables in the final master PML4).
 */
PHDRS {
    boot_ro PT_LOAD FLAGS(4); /* R-- : .multiboot_header, .boot.rodata */
    boot_rx PT_LOAD FLAGS(5); /* R-X : .boot.text */
    boot_rw PT_LOAD FLAGS(6); /* RW- : .boot.data, .boot.bss */
    text    PT_LOAD FLAGS(5); /* R-X : kernel .text */
    rodata  PT_LOAD FLAGS(4); /* R-- : kernel .rodata, static READONLY .rodata.relro */
    data    PT_LOAD FLAGS(6); /* RW- : kernel .data, .bss */
}

SECTIONS {
    . = KERNEL_PHYS_BASE;
    __kernel_phys_start = .;

    /* Multiboot2 header stays within the first 32 KiB of the ELF file (R--, non-executable) */
    .boot.ro ALIGN(4K) : AT(ADDR(.boot.ro)) {
        KEEP(*(.multiboot_header))
        *(.boot.rodata)
    } :boot_ro
    . = ALIGN(4K);

    .boot.text ALIGN(4K) : AT(ADDR(.boot.text)) {
        *(.boot.text)
    } :boot_rx
    . = ALIGN(4K);

    .boot.data ALIGN(4K) : AT(ADDR(.boot.data)) {
        *(.boot.data)
    } :boot_rw
    . = ALIGN(4K);

    .boot.bss ALIGN(4K) (NOLOAD) : AT(ADDR(.boot.bss)) {
        *(.boot.bss)
    } :boot_rw
    . = ALIGN(4K);
    __boot_phys_end = .;

    . += KERNEL_VIRT_OFFSET;

    __text_start = .;
    .text ALIGN(4K) : AT(ADDR(.text) - KERNEL_VIRT_OFFSET) {
        *(.text .text.*)
    } :text
    . = ALIGN(4K);
    __text_end = .;

    __rodata_start = .;
    .rodata ALIGN(4K) : AT(ADDR(.rodata) - KERNEL_VIRT_OFFSET) {
        *(.rodata .rodata.*)
    } :rodata
    .rodata.relro ALIGN(4K) (READONLY) : AT(ADDR(.rodata.relro) - KERNEL_VIRT_OFFSET) {
        *(.data.rel.ro .data.rel.ro.* .got .got.*)
    } :rodata
    . = ALIGN(4K);
    __rodata_end = .;

    __data_start = .;
    .data ALIGN(4K) : AT(ADDR(.data) - KERNEL_VIRT_OFFSET) {
        *(.data .data.*)
    } :data
    . = ALIGN(4K);
    __data_end = .;

    __bss_start = .;
    .bss ALIGN(4K) (NOLOAD) : AT(ADDR(.bss) - KERNEL_VIRT_OFFSET) {
        *(.bss .bss.*)
        *(COMMON)
    } :data
    . = ALIGN(4K);
    __bss_end = .;

    __kernel_phys_end = . - KERNEL_VIRT_OFFSET;

    /DISCARD/ : {
        *(.eh_frame)
        *(.comment)
        *(.note.*)
    }
}
