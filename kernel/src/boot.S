; Aegis Kernel — Multiboot2 x86_64 Higher-Half Bootstrap (M2-A, M2_SPEC v0.2.2)
;
; Temporary Bootstrap Exception (Documented):
;   ELF PHDRS cleanly separate boot_ro (R--), boot_rx (R-X), boot_rw (RW-),
;   text (R-X), rodata (R--), and data (RW-). However, this bootstrap assembly
;   still builds temporary writable+executable 2 MiB mappings in p2_table during
;   the brief 32->64 transition before Rust builds and activates the final master
;   PML4 (PML4[0..255]==0, 4 KiB cross-alias W^X). Continuous boot-time W^X is
;   NOT claimed solely from clean ELF program headers.

section .multiboot_header progbits alloc noexec nowrite align=8
header_start:
    dd 0xe85250d6                                   ; Multiboot2 magic
    dd 0                                            ; Architecture: 0 (x86 protected mode)
    dd header_end - header_start                    ; Header length
    dd -(0xe85250d6 + 0 + (header_end - header_start)) ; Checksum

    ; End tag
    dw 0
    dw 0
    dd 8
header_end:

section .boot.rodata progbits alloc noexec nowrite align=8
gdt64_low:
    dq 0
.code: equ $ - gdt64_low
    dq (1 << 43) | (1 << 44) | (1 << 47) | (1 << 53) | (1 << 41)
.data: equ $ - gdt64_low
    dq (1 << 44) | (1 << 47) | (1 << 41)
.pointer:
    dw $ - gdt64_low - 1
    dq gdt64_low

section .boot.text progbits alloc exec nowrite align=16
bits 32
global _start
extern kmain

_start:
    cli
    mov esp, low_stack_top
    ; Preserve Multiboot2 magic (eax) and physical info pointer (ebx)
    mov edi, eax
    mov esi, ebx

    ; Zero the 5 bootstrap page tables (5 * 4096 bytes = 5120 dwords)
    push edi
    mov edi, p4_table
    xor eax, eax
    mov ecx, 5120
    cld
    rep stosd
    pop edi

    ; PML4[0]   -> p3_low_table  (temporary 1 GiB identity map)
    mov eax, p3_low_table
    or eax, 0b11
    mov [p4_table], eax

    ; PML4[256] -> p3_hhdm_table (temporary 1 GiB HHDM at 0xFFFF_8000_0000_0000)
    mov eax, p3_hhdm_table
    or eax, 0b11
    mov [p4_table + 256 * 8], eax

    ; PML4[511] -> p3_high_table (higher-half kernel at 0xFFFF_FFFF_8000_0000)
    mov eax, p3_high_table
    or eax, 0b11
    mov [p4_table + 511 * 8], eax

    ; p3_low_table[0]    -> p2_table
    mov eax, p2_table
    or eax, 0b11
    mov [p3_low_table], eax

    ; p3_hhdm_table[0]   -> p2_table
    mov eax, p2_table
    or eax, 0b11
    mov [p3_hhdm_table], eax

    ; p3_high_table[510] -> p2_table (510 * 1 GiB inside PML4[511] == 0xFFFF_FFFF_8000_0000)
    mov eax, p2_table
    or eax, 0b11
    mov [p3_high_table + 510 * 8], eax

    ; Map first 1 GiB via 512 x 2 MiB temporary bootstrap pages (Present | Writable | Huge)
    xor ecx, ecx
.map_p2_loop:
    mov eax, 0x200000
    mul ecx
    or eax, 0b10000011
    mov [p2_table + ecx * 8], eax
    mov dword [p2_table + ecx * 8 + 4], 0
    inc ecx
    cmp ecx, 512
    jne .map_p2_loop

    ; Load bootstrap PML4 into CR3
    mov eax, p4_table
    mov cr3, eax

    ; Enable PAE (CR4.PAE = bit 5)
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax

    ; Enable Long Mode (LME = bit 8) and No-Execute (NXE = bit 11) in IA32_EFER
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr

    ; Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16)
    mov eax, cr0
    or eax, (1 << 31) | (1 << 16)
    mov cr0, eax

    ; Load temporary low 64-bit GDT and far-jump to 64-bit mode
    lgdt [gdt64_low.pointer]
    jmp gdt64_low.code:long_mode_start

bits 64
long_mode_start:
    mov ax, gdt64_low.data
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    ; Zero-extend preserved 32-bit Multiboot2 args in rdi (magic) and rsi (info phys ptr)
    mov edi, edi
    mov esi, esi

    ; Jump via full 64-bit address into higher-half .text (>= 0xFFFF_FFFF_8010_0000)
    mov rax, qword higher_half_entry
    jmp rax

section .boot.data progbits alloc noexec write align=8
boot_data_anchor:
    dq 0

section .boot.bss nobits alloc noexec write align=4096
p4_table:
    resb 4096
p3_low_table:
    resb 4096
p3_hhdm_table:
    resb 4096
p3_high_table:
    resb 4096
p2_table:
    resb 4096
align 16
low_stack_bottom:
    resb 16384
low_stack_top:

; --- Higher-Half Kernel Entry & Runtime Stack Switch Helper ---
section .text progbits alloc exec nowrite align=16
bits 64
global higher_half_entry
global switch_stack_and_continue

higher_half_entry:
    ; Reload GDT with higher-half virtual address so GDTR stays valid after PML4[0] removal
    lea rax, [rel gdt64_high_ptr]
    lgdt [rax]

    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    push 0x08
    lea rax, [rel .cs_reloaded]
    push rax
    retfq

.cs_reloaded:
    lea rsp, [rel high_boot_stack_top]
    and rsp, -16
    xor rbp, rbp
    call kmain

.halt:
    cli
    hlt
    jmp .halt

; extern "C" fn switch_stack_and_continue(new_rsp: u64, entry: extern "C" fn() -> !) -> !
switch_stack_and_continue:
    mov rsp, rdi
    and rsp, -16
    xor rbp, rbp
    jmp rsi

section .rodata progbits alloc noexec nowrite align=8
gdt64_high:
    dq 0                                            ; 0x00: Null
    dq (1 << 43) | (1 << 44) | (1 << 47) | (1 << 53) | (1 << 41) ; 0x08: Kernel Code 64-bit
    dq (1 << 44) | (1 << 47) | (1 << 41)            ; 0x10: Kernel Data
gdt64_high_ptr:
    dw gdt64_high_ptr - gdt64_high - 1
    dq gdt64_high

section .bss nobits alloc noexec write align=16
global high_boot_stack_bottom
global high_boot_stack_top
high_boot_stack_bottom:
    resb 32768
high_boot_stack_top:

section .note.GNU-stack noalloc noexec nowrite progbits
