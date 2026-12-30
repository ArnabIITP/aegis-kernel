ENTRY(_start)

KERNEL_PHYS_BASE = 0x00100000;
KERNEL_VIRT_OFFSET = 0xFFFFFFFF80000000;

SECTIONS {
    . = KERNEL_PHYS_BASE;
    __kernel_phys_start = .;

    .boot ALIGN(4K) : AT(ADDR(.boot)) {
        KEEP(*(.multiboot_header))
        *(.boot.text)
        *(.boot.rodata)
        *(.boot.data)
    }
    . = ALIGN(4K);

    .boot_bss ALIGN(4K) (NOLOAD) : AT(ADDR(.boot_bss)) {
        *(.boot.bss)
    }
    . = ALIGN(4K);
    __boot_phys_end = .;

    . += KERNEL_VIRT_OFFSET;

    __text_start = .;
    .text ALIGN(4K) : AT(ADDR(.text) - KERNEL_VIRT_OFFSET) {
        *(.text .text.*)
    }
    . = ALIGN(4K);
    __text_end = .;

    __rodata_start = .;
    .rodata ALIGN(4K) : AT(ADDR(.rodata) - KERNEL_VIRT_OFFSET) {
        *(.rodata .rodata.* .data.rel.ro .data.rel.ro.* .got .got.*)
    }
    . = ALIGN(4K);
    __rodata_end = .;

    __data_start = .;
    .data ALIGN(4K) : AT(ADDR(.data) - KERNEL_VIRT_OFFSET) {
        *(.data .data.*)
    }
    . = ALIGN(4K);
    __data_end = .;

    __bss_start = .;
    .bss ALIGN(4K) : AT(ADDR(.bss) - KERNEL_VIRT_OFFSET) {
        *(.bss .bss.*)
        *(COMMON)
    }
    . = ALIGN(4K);
    __bss_end = .;

    __kernel_phys_end = . - KERNEL_VIRT_OFFSET;

    /DISCARD/ : {
        *(.eh_frame)
        *(.comment)
        *(.note.*)
    }
}
