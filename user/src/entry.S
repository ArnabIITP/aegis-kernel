.intel_syntax noprefix

.section .text._start,"ax",@progbits
.global _start
.type _start,@function
_start:
    movabs rax, 0xAE6150000000002D
    push rax
    pop rbx

.global _m2d_ud2_site
.type _m2d_ud2_site,@function
_m2d_ud2_site:
    ud2

.size _start, .-_start
.size _m2d_ud2_site, .-_m2d_ud2_site

/* Retained sentinels force one file-backed byte in each non-RX load segment. */
.section .rodata.m2d,"a",@progbits
.global _m2d_rodata_probe
_m2d_rodata_probe:
    .byte 0x52

.section .data.m2d,"aw",@progbits
.global _m2d_data_probe
_m2d_data_probe:
    .byte 0x57

.section .bss.m2d,"aw",@nobits
.balign 16
.global _m2d_bss_probe
_m2d_bss_probe:
    .skip 16

.section .note.GNU-stack,"",@progbits
