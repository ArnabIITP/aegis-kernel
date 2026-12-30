; Aegis Kernel M2-C: fault-safe SMAP user-memory byte copy.
; SysV ABI: RDI=kernel/user destination, RSI=kernel/user source, RDX=len; RAX=0 or -EFAULT.
; The registered fault interval covers only REP MOVSB; the #PF handler rewrites RIP to
; __aegis_user_copy_fault and clears saved RFLAGS.AC before IRETQ.
bits 64

extern AEGIS_SMAP_ENABLED

section .text progbits alloc exec nowrite align=16
global __aegis_user_copy
global __aegis_user_copy_start
global __aegis_user_copy_end
global __aegis_user_copy_fault

__aegis_user_copy:
    test rdx, rdx
    jz aegis_user_copy_success
    mov rcx, rdx                         ; REP MOVSB consumes RCX, not RDX

    cmp qword [rel AEGIS_SMAP_ENABLED], 0
    je aegis_user_copy_copy
    stac

aegis_user_copy_copy:
    cld
__aegis_user_copy_start:
    rep movsb
__aegis_user_copy_end:
    cmp qword [rel AEGIS_SMAP_ENABLED], 0
    je aegis_user_copy_success
    clac

aegis_user_copy_success:
    xor eax, eax
    ret

; Entered only from the kernel #PF fixup path, after saved AC has been cleared.
; The dispatcher places 1 in saved RAX iff SMAP is active. This landing pad performs
; no memory access, defensively clears AC, and returns -EFAULT.
__aegis_user_copy_fault:
    test rax, rax
    jz aegis_user_copy_fault_return
    clac
aegis_user_copy_fault_return:
    mov rax, -14
    ret

; Deliberate M2C-03 supervisor access probe: no STAC is issued.
; The caller passes a mapped USER=1 address in RDI. With SMAP active and AC=0,
; the single load must raise a supervisor-mode protection #PF.
global aegis_m2c_smap_probe
global aegis_m2c_smap_probe_site
global aegis_m2c_smap_probe_recover
aegis_m2c_smap_probe:
    xor eax, eax
aegis_m2c_smap_probe_site:
    mov al, byte [rdi]
    ret
aegis_m2c_smap_probe_recover:
    mov eax, 1
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
