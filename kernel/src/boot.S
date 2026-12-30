; Aegis Kernel — Multiboot2 x86_64 Bootstrap (32-bit Protected Mode -> 64-bit Long Mode)
; Zero Linux, zero Fedora. Directly invoked by GRUB2 from standalone aegis-kernel.iso.

section .multiboot_header
align 8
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

section .boot.text
bits 32
global _start
extern kmain

_start:
    cli
    mov esp, stack_top
    ; Preserve Multiboot2 magic (eax) and info pointer (ebx)
    mov edi, eax
    mov esi, ebx

    ; Set up 4-level paging: identity-map first 1 GiB using 512 x 2 MiB huge pages
    mov eax, p3_table
    or eax, 0b11                                    ; Present + Writable
    mov [p4_table], eax

    mov eax, p2_table
    or eax, 0b11                                    ; Present + Writable
    mov [p3_table], eax

    xor ecx, ecx
.map_p2_loop:
    mov eax, 0x200000                               ; 2 MiB per page
    mul ecx
    or eax, 0b10000011                              ; Present + Writable + Huge (PS)
    mov [p2_table + ecx * 8], eax
    mov dword [p2_table + ecx * 8 + 4], 0
    inc ecx
    cmp ecx, 512
    jne .map_p2_loop

    ; Load PML4 into CR3
    mov eax, p4_table
    mov cr3, eax

    ; Enable PAE (CR4.PAE = bit 5)
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax

    ; Enable Long Mode (LME = bit 8) and No-Execute (NXE = bit 11) in IA32_EFER MSR (0xC0000080)
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr

    ; Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16)
    mov eax, cr0
    or eax, (1 << 31) | (1 << 16)
    mov cr0, eax

    ; Load 64-bit GDT and far jump to 64-bit code segment (0x08)
    lgdt [gdt64.pointer]
    jmp gdt64.code:long_mode_start

bits 64
long_mode_start:
    mov ax, gdt64.data
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    ; Align 64-bit stack to 16-byte System V ABI boundary
    mov rsp, stack_top
    and rsp, -16

    ; Zero-extend preserved 32-bit Multiboot2 args in rdi (magic) and rsi (info ptr)
    mov edi, edi
    mov esi, esi

    call kmain

.halt:
    cli
    hlt
    jmp .halt

section .rodata
align 8
gdt64:
    dq 0                                            ; 0x00: Null descriptor
.code: equ $ - gdt64
    dq (1 << 43) | (1 << 44) | (1 << 47) | (1 << 53) | (1 << 41) ; 0x08: 64-bit Ring 0 Code
.data: equ $ - gdt64
    dq (1 << 44) | (1 << 47) | (1 << 41)            ; 0x10: 64-bit Ring 0 Data
.pointer:
    dw $ - gdt64 - 1
    dq gdt64

section .bss
align 4096
p4_table:
    resb 4096
p3_table:
    resb 4096
p2_table:
    resb 4096
align 16
stack_bottom:
    resb 65536
stack_top:
