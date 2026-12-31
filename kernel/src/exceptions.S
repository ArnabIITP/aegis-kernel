; Aegis Kernel — Normalized x86_64 Exception Entry Stubs & M2-B Hardware Probes (M2_SPEC v0.2.2)
;
; Produces the exact 23-word (184-byte) ExceptionFrame on both standard and paranoid IST paths,
; aligns RSP to 16 bytes before `call rust_exception_dispatch` (passing pre-call RSP in rsi),
; executes `clac` strictly when AEGIS_SMAP_ENABLED != 0, and verifies IA32_GS_BASE directly on
; paranoid IST vectors (#DB, NMI, #DF, #GP, #MC).

section .text progbits alloc exec nowrite align=16
bits 64

extern rust_exception_dispatch
extern AEGIS_SMAP_ENABLED
extern AEGIS_PER_CPU_ADDR

%macro PUSH_GPRS 0
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
%endmacro

%macro POP_GPRS 0
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
%endmacro

; Standard entry stub (non-IST vectors): conditional swapgs based on (frame.cs & 3) == 3
isr_common_standard:
    PUSH_GPRS
    cld
    cmp qword [rel AEGIS_SMAP_ENABLED], 0
    je .no_clac
    clac
.no_clac:
    test qword [rsp + 19 * 8], 3        ; (frame.cs & 3) == 3 ?
    jz .no_swapgs
    swapgs
    mov qword [rsp + 15 * 8], 1         ; frame.did_swapgs = 1
.no_swapgs:
    mov rdi, rsp                        ; arg0 = &mut ExceptionFrame
    sub rsp, 8                          ; 16-byte align RSP (23*8 + 8 = 192 = 16*12)
    mov rsi, rsp                        ; arg1 = pre-call RSP for live alignment assertion
    call rust_exception_dispatch        ; returns ExceptionDisposition in rax (0=normal, 1=terminal kernel resume)
    add rsp, 8
    cmp rax, 1                          ; ResumeKernelAfterUserTermination?
    je .ret_no_swapgs                   ; NEVER swapgs back to user state on terminal return
    cmp qword [rsp + 15 * 8], 0
    je .ret_no_swapgs
    swapgs
.ret_no_swapgs:
    POP_GPRS
    add rsp, 24                         ; drop did_swapgs, vector, error_code
    iretq

; Paranoid IST entry stub (#DB, NMI, #DF, #GP, #MC): never trusts (frame.cs & 3);
; reads IA32_GS_BASE directly and compares against AEGIS_PER_CPU_ADDR.
isr_common_paranoid:
    PUSH_GPRS
    cld
    cmp qword [rel AEGIS_SMAP_ENABLED], 0
    je .no_clac
    clac
.no_clac:
    mov ecx, 0xC0000101                 ; MSR_IA32_GS_BASE
    rdmsr                               ; edx:eax = active GS_BASE
    shl rdx, 32
    or rax, rdx
    cmp rax, [rel AEGIS_PER_CPU_ADDR]
    je .gs_is_kernel
    swapgs
    mov qword [rsp + 15 * 8], 1         ; frame.did_swapgs = 1
.gs_is_kernel:
    mov rdi, rsp                        ; arg0 = &mut ExceptionFrame
    sub rsp, 8                          ; 16-byte align RSP before call
    mov rsi, rsp                        ; arg1 = pre-call RSP
    call rust_exception_dispatch        ; returns ExceptionDisposition in rax (0=normal, 1=terminal kernel resume)
    add rsp, 8
    cmp rax, 1                          ; ResumeKernelAfterUserTermination?
    je .ret_no_swapgs                   ; NEVER swapgs back to user state on terminal return
    cmp qword [rsp + 15 * 8], 0
    je .ret_no_swapgs
    swapgs
.ret_no_swapgs:
    POP_GPRS
    add rsp, 24                         ; drop did_swapgs, vector, error_code
    iretq

; Macros generating all 32 architectural exception stubs
%macro ISR_STD_NOERR 1
global isr_vec_%1
isr_vec_%1:
    push qword 0                        ; synthetic error_code
    push qword %1                       ; vector
    push qword 0                        ; did_swapgs = 0
    jmp isr_common_standard
%endmacro

%macro ISR_STD_ERR 1
global isr_vec_%1
isr_vec_%1:
    push qword %1                       ; vector (CPU already pushed error_code)
    push qword 0                        ; did_swapgs = 0
    jmp isr_common_standard
%endmacro

%macro ISR_PARANOID_NOERR 1
global isr_vec_%1
isr_vec_%1:
    push qword 0                        ; synthetic error_code
    push qword %1                       ; vector
    push qword 0                        ; did_swapgs = 0
    jmp isr_common_paranoid
%endmacro

%macro ISR_PARANOID_ERR 1
global isr_vec_%1
isr_vec_%1:
    push qword %1                       ; vector (CPU already pushed error_code)
    push qword 0                        ; did_swapgs = 0
    jmp isr_common_paranoid
%endmacro

ISR_STD_NOERR      0   ; #DE
ISR_PARANOID_NOERR 1   ; #DB  (IST4)
ISR_PARANOID_NOERR 2   ; NMI  (IST2)
ISR_STD_NOERR      3   ; #BP
ISR_STD_NOERR      4   ; #OF
ISR_STD_NOERR      5   ; #BR
ISR_STD_NOERR      6   ; #UD
ISR_STD_NOERR      7   ; #NM
ISR_PARANOID_ERR   8   ; #DF  (IST1)
ISR_STD_NOERR      9   ; Coprocessor Segment Overrun
ISR_STD_ERR        10  ; #TS
ISR_STD_ERR        11  ; #NP
ISR_STD_ERR        12  ; #SS
ISR_PARANOID_ERR   13  ; #GP  (IST5)
ISR_STD_ERR        14  ; #PF
ISR_STD_NOERR      15  ; Reserved
ISR_STD_NOERR      16  ; #MF
ISR_STD_ERR        17  ; #AC
ISR_PARANOID_NOERR 18  ; #MC  (IST3)
ISR_STD_NOERR      19  ; #XM
ISR_STD_NOERR      20  ; #VE
ISR_STD_ERR        21  ; #CP
ISR_STD_NOERR      22
ISR_STD_NOERR      23
ISR_STD_NOERR      24
ISR_STD_NOERR      25
ISR_STD_NOERR      26
ISR_STD_NOERR      27
ISR_STD_NOERR      28
ISR_STD_ERR        29  ; #VC
ISR_STD_ERR        30  ; #SX
ISR_STD_NOERR      31

; Unexpected external interrupt stub (vectors 32..255) — paranoid path ensures kernel GS
; even if an external IRQ ever fires during a user-GS window.
global isr_vec_unexpected_irq
isr_vec_unexpected_irq:
    push qword 0                        ; synthetic error_code
    push qword 0xFF                     ; sentinel unexpected external IRQ vector
    push qword 0                        ; did_swapgs = 0
    jmp isr_common_paranoid

; Export table of 32 handler pointers for Rust IDT installation
section .rodata progbits alloc noexec nowrite align=8
global AEGIS_ISR_TABLE
AEGIS_ISR_TABLE:
    dq isr_vec_0,  isr_vec_1,  isr_vec_2,  isr_vec_3
    dq isr_vec_4,  isr_vec_5,  isr_vec_6,  isr_vec_7
    dq isr_vec_8,  isr_vec_9,  isr_vec_10, isr_vec_11
    dq isr_vec_12, isr_vec_13, isr_vec_14, isr_vec_15
    dq isr_vec_16, isr_vec_17, isr_vec_18, isr_vec_19
    dq isr_vec_20, isr_vec_21, isr_vec_22, isr_vec_23
    dq isr_vec_24, isr_vec_25, isr_vec_26, isr_vec_27
    dq isr_vec_28, isr_vec_29, isr_vec_30, isr_vec_31

; --- Controlled M2-B Hardware Exception Verification Probes ---
section .text progbits alloc exec nowrite align=16

; Trigger genuine hardware #DB via RFLAGS.TF single-step trap with normal kernel GS active.
; Intel SDM: setting TF via popfq delivers #DB after the immediately following instruction (nop).
global aegis_m2b_trigger_db_tf_normal
aegis_m2b_trigger_db_tf_normal:
    pushfq
    or qword [rsp], (1 << 8)
    popfq
    nop
    ret

; Temporarily swap GS to 0 (simulating Ring 0 SYSCALL/SYSRET transition window with user GS),
; trigger genuine hardware #DB via RFLAGS.TF single-step trap on IST4, read IA32_GS_BASE
; post-iretq, then restore kernel GS. Returns post-iretq IA32_GS_BASE (must be 0).
global aegis_m2b_probe_paranoid_gs_db_tf
aegis_m2b_probe_paranoid_gs_db_tf:
    swapgs
    pushfq
    or qword [rsp], (1 << 8)
    popfq
    nop
    mov ecx, 0xC0000101
    rdmsr
    shl rdx, 32
    or rax, rdx
    swapgs
    ret

; Controlled non-canonical read forcing genuine hardware #GP (Vector 13 on IST5)
global aegis_m2b_probe_gp
global aegis_m2b_gp_fault_site
global aegis_m2b_gp_recover
aegis_m2b_probe_gp:
    mov rax, 0x0000800000000000
aegis_m2b_gp_fault_site:
    mov rax, [rax]
    xor eax, eax
    ret
aegis_m2b_gp_recover:
    mov eax, 1
    ret

; Controlled #PF while RFLAGS.AC == 1 (requires SMAP active): proves stub clac cleared live AC
; and #PF handler cleared saved frame.rflags.AC before iretq.
; Returns 1 iff iretq restored AC == 0.
global aegis_m2b_probe_pf_ac
global aegis_m2b_pf_fault_site
global aegis_m2b_pf_recover
aegis_m2b_probe_pf_ac:
    stac
    mov rax, 0x1000
aegis_m2b_pf_fault_site:
    mov rax, [rax]
    clac
    xor eax, eax
    ret
aegis_m2b_pf_recover:
    pushfq
    pop rax
    clac
    test rax, (1 << 18)
    jnz .ac_leaked
    mov eax, 1
    ret
.ac_leaked:
    xor eax, eax
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
