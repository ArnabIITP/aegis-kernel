; Aegis Kernel — Controlled CPL=3 Entry Trampoline & Clean Kernel Resume (M2D-04 / M2D-05)
;
; Enters hardware Ring 3 via `iretq` with:
;   - IF = 0 throughout the kernel trampoline (IF = 1 enabled atomically by `iretq` via RFLAGS = 0x202)
;   - Kernel callee-saved state + continuation RIP/RSP saved in trusted kernel-owned memory
;   - User data selectors (0x1B) loaded BEFORE clearing FS_BASE/GS_BASE and setting KERNEL_GS_BASE
;   - All 15 GPRs zeroed prior to `iretq` so zero Ring 0 pointers leak into user space

section .text progbits alloc exec nowrite align=16
bits 64

extern AEGIS_PER_CPU_ADDR

; extern "C" fn aegis_enter_user_m2d(
;     entry_rip: u64,              ; rdi
;     user_rsp: u64,               ; rsi
;     cont: *mut KernelContinuation ; rdx
; ) -> u64;
global aegis_enter_user_m2d
aegis_enter_user_m2d:
    cli
    lea rax, [rel .resume_from_user]
    mov [rdx + 0],  rax                 ; cont.rip
    mov [rdx + 8],  rsp                 ; cont.rsp (points at Rust caller's return address)
    mov [rdx + 16], rbx                 ; cont.rbx
    mov [rdx + 24], rbp                 ; cont.rbp
    mov [rdx + 32], r12                 ; cont.r12
    mov [rdx + 40], r13                 ; cont.r13
    mov [rdx + 48], r14                 ; cont.r14
    mov [rdx + 56], r15                 ; cont.r15

    mov r8, rdi                         ; r8  = entry_rip (0x0040_0000)
    mov r9, rsi                         ; r9  = user_rsp  (USER_STACK_TOP)
    mov r10, [rel AEGIS_PER_CPU_ADDR]   ; r10 = &AEGIS_PER_CPU (read while DS=0x10)

    ; Load user data selector 0x1B into DS, ES, FS, GS
    mov ax, 0x1B
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax

    ; Program FS_BASE = 0, GS_BASE = 0, KERNEL_GS_BASE = &AEGIS_PER_CPU
    ; strictly AFTER loading FS/GS selectors (which clear base MSRs on x86_64).
    xor eax, eax
    xor edx, edx
    mov ecx, 0xC0000100                 ; MSR_IA32_FS_BASE
    wrmsr
    mov ecx, 0xC0000101                 ; MSR_IA32_GS_BASE
    wrmsr

    mov eax, r10d
    mov rdx, r10
    shr rdx, 32
    mov ecx, 0xC0000102                 ; MSR_IA32_KERNEL_GS_BASE
    wrmsr

    ; Construct architectural 5-qword Ring 3 IRETQ frame on Ring 0 stack
    push qword 0x1B                     ; SS = SEL_USER_DATA (0x18 | 3)
    push r9                             ; RSP = USER_STACK_TOP
    push qword 0x202                    ; RFLAGS = IF=1, reserved1=1, IOPL=0, TF=0, AC=0, DF=0
    push qword 0x23                     ; CS = SEL_USER_CODE (0x20 | 3)
    push r8                             ; RIP = entry_rip

    ; Sanitize all 15 GPRs before entering CPL=3
    xor eax, eax
    xor ebx, ebx
    xor ecx, ecx
    xor edx, edx
    xor esi, esi
    xor edi, edi
    xor ebp, ebp
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d

    iretq

.resume_from_user:
    ; Resumed via synthetic Ring 0 IRETQ (CS=0x08, SS=0x10, RFLAGS=0x02, RSP=cont.rsp)
    ; with callee-saved GPRs restored and kernel IA32_GS_BASE kept active (no user swapgs).
    ; Reload DS/ES/FS = 0x10; leave GS untouched so Rust can verify live IA32_GS_BASE first.
    push rax
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    pop rax
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
