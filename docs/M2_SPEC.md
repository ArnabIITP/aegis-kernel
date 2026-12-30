# Milestone M2 — Hardware-Enforced Ring 3 Execution & Isolation Specification

**Status:** Implementation-ready engineering specification for Milestone M2.  
**Target Architecture:** `x86_64` (QEMU `q35` / standard x86_64 PC).  
**Primary Goal:** Transition AegisOS from a Ring 0 prototype (M1) to genuine **hardware-enforced user/kernel privilege separation** where real unprivileged Ring 3 (`CPL=3`) ELF64 processes execute in isolated virtual address spaces, invoke kernel services strictly through a defined `syscall`/`sysret` ABI, and are safely terminated by the kernel if they attempt to access kernel memory or execute privileged instructions.

---

## 1. Closing the M1 Source-Level Discrepancies (Mandatory Prerequisites in M2)

1. **Verified Physical Frame Zeroing:**
   * `FrameAllocator` in `crates/aegis-core/src/memory.rs` remains a pure `no_std` physical-frame bitmap manager (so it stays host-testable without dereferencing raw physical pointers).
   * Inside `kernel/src/mm/mod.rs`, `KernelMemory::alloc_zeroed_frame()` allocates a frame from `FrameAllocator`, accesses its direct physical mapping, zeroes all 4,096 bytes with `core::ptr::write_bytes(..., 0, 4096)` followed by a compiler fence, and `free_and_scrub_frame()` scrubs all 4,096 bytes before returning the frame to `FrameAllocator`.
2. **Kernel-Private Capability Minting:**
   * User-mode code never links against `CSpace`. Every `Process` struct owns its `CSpace` inside Ring 0 kernel memory.
   * No syscall exposes `mint()`. Only kernel boot/supervisor initialization (and later explicit parent-resource allocation syscalls) can create root capabilities. Ring 3 can only pass integer `CapHandle` values `(slot, generation)` to syscalls and call `SYS_CAP_DERIVE` (strictly attenuating rights) or `SYS_CAP_REVOKE`.
3. **Real Hardware Traps vs. Demonstrations:**
   * Replace the M1 `int 0x80` placeholder with proper `x86_64` `syscall`/`sysret` MSRs (`IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`) plus dedicated exception handlers for `#PF` (vector 14), `#GP` (vector 13), `#UD` (vector 6), and `#DF` (vector 8 on IST1).

---

## 2. Virtual Address-Space Model (`x86_64` 4-Level Paging)

AegisOS uses a clean split canonical 48-bit virtual address space per process:

| Virtual Address Range | Privilege | Flags & Rules | Purpose |
| :--- | :--- | :--- | :--- |
| `0x0000_0000_0000_0000` – `0x0000_0000_003F_FFFF` | Unmapped | Guard (4 MiB) | Null-pointer & low-address dereference trap |
| `0x0000_0000_0040_0000` – `0x0000_3FFF_FFFF_FFFF` | Ring 3 (`USER`) | Strict **`W^X`**: `.text` = `R+X`, `.rodata` = `R`, `.data`/`.bss` = `R+W+NX` | User ELF64 image segments & heap |
| `0x0000_7FFF_F000_0000` – `0x0000_7FFF_FFFF_EFFF` | Ring 3 (`USER`) | `R+W+NX` with 4 KiB unmapped guard page at bottom | User stack (default 64 KiB in M2) |
| `0x0000_8000_0000_0000` – `0xFFFF_7FFF_FFFF_FFFF` | Non-canonical | CPU `#GP` on access | Architectural non-canonical hole |
| `0xFFFF_8000_0000_0000` – `0xFFFF_FFFF_FFFF_FFFF` | Ring 0 (`SUPERVISOR`) | **Never** sets `USER_ACCESSIBLE` (`bit 2 = 0`); `NXE` enforced on data/stacks | Kernel physical direct map, kernel image, kernel heap, per-process `CSpace`, kernel stacks |

### Per-Process `CR3` Isolation Rules
* Each user process receives a freshly allocated, zeroed **PML4** table.
* Upper half entries (`PML4[256..512]`) are cloned from the kernel master PML4 (all with `USER_ACCESSIBLE = 0`).
* Lower half entries (`PML4[0..256]`) belong exclusively to that process—zero sharing unless explicitly mapped via a shared-memory capability.
* Enable `CR4.SMEP` (Supervisor Mode Execution Prevention) and `CR4.SMAP` (Supervisor Mode Access Prevention) if CPUID reports support.

---

## 3. CPU Privilege & Descriptor Tables (GDT + TSS + IST)

Replace the minimal M1 GDT in `boot.S` with a full Rust-initialized 64-bit GDT + TSS (`kernel/src/arch/x86_64/gdt.rs`):

| Selector | Descriptor | DPL | Purpose |
| :--- | :--- | :--- | :--- |
| `0x00` | Null | — | Mandatory null entry |
| `0x08` | Kernel Code (64-bit) | 0 | Ring 0 kernel execution (`IA32_STAR[47:32] = 0x08`) |
| `0x10` | Kernel Data | 0 | Ring 0 data & stack |
| `0x18` | User Data (`0x1B` with RPL=3) | 3 | Ring 3 data & stack (ordered before User Code as required by `sysret`) |
| `0x20` | User Code 64-bit (`0x23` with RPL=3) | 3 | Ring 3 user execution (`IA32_STAR[63:48] = 0x10`) |
| `0x28` | 64-bit TSS (16-byte system entry) | 0 | Holds `RSP0` (per-process kernel trap stack) and `IST1` (dedicated 16 KiB `#DF` double-fault stack) |

---

## 4. Syscall ABI v0.1 (`syscall` / `sysretq`)

### Register Convention
* **Instruction:** `syscall` (user → kernel), `sysretq` (kernel → user)
* **Inputs:**
  * `rax` = Syscall number (`u64`)
  * `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` = Arguments 0..5 (`r10` replaces `rcx` because CPU saves user `RIP` into `rcx` and `RFLAGS` into `r11`)
* **Outputs:**
  * `rax` = Non-negative result (`>= 0`) on success, or negative `Errno` (`< 0`) on failure
* **Preserved:** `rbx`, `rbp`, `rsp`, `r12`–`r15`
* **User Pointer Validation:** Every user pointer + length passed to a syscall MUST be validated to lie strictly within `0x0000_0000_0040_0000 ..= 0x0000_7FFF_FFFF_FFFF` without integer overflow before dereferencing.

### Initial M2 Syscall Table (Shared in `crates/aegis-abi`)

| Number | Name | Arguments | Required Capability | Return Value |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `SYS_EXIT` | `rdi = exit_code` | None | Does not return; tears down process, scrubs frames, yields to kernel test/supervisor |
| `1` | `SYS_YIELD` | None | None | `0` (voluntary yield; preemptive switching added in M3) |
| `2` | `SYS_CONSOLE_WRITE` | `rdi = cap_handle_packed`, `rsi = buf_ptr`, `rdx = len (<= 256)` | `ObjectKind::Console` + `Rights::WRITE` | Bytes written or `-EACCES` / `-EFAULT` |
| `3` | `SYS_CAP_DERIVE` | `rdi = src_handle_packed`, `rsi = new_rights_bits` | `Rights::GRANT` + `new_rights ⊆ parent_rights` | Packed new `CapHandle` or `-EPERM` / `-EACCES` |
| `4` | `SYS_CAP_REVOKE` | `rdi = handle_packed` | Valid handle in caller's `CSpace` | `0` or `-EINVAL` |
| `5` | `SYS_IPC_SEND` | `rdi = ep_handle_packed`, `rsi = buf_ptr`, `rdx = len (<= 64)` | `ObjectKind::Endpoint` + `Rights::SEND` | `0` or `-EACCES` / `-EAGAIN` / `-EFAULT` |
| `6` | `SYS_IPC_RECV` | `rdi = ep_handle_packed`, `rsi = out_buf_ptr`, `rdx = max_len` | `ObjectKind::Endpoint` + `Rights::RECV` | Bytes copied or `-EACCES` / `-EAGAIN` / `-EFAULT` |
| `7` | `SYS_GET_PID` | None | None | Caller `pid` (`u64`) |

*Handle Packing (`u64`):* `(generation as u64) << 16 | (slot as u64)` so a single register carries the full unforgeable `(slot, generation)` pair.

### Standard Negative Error Codes (`aegis-abi`)
* `-1` (`EPERM`): Privilege escalation denied (`CapError::EscalationDenied`)
* `-2` (`ENOENT`): Object or endpoint not found
* `-11` (`EAGAIN`): IPC queue full or empty
* `-12` (`ENOMEM`): Out of physical frames or capability slots
* `-13` (`EACCES`): Invalid, revoked, wrong-kind, or insufficient-rights capability
* `-14` (`EFAULT`): Invalid or kernel-space user pointer
* `-22` (`EINVAL`): Invalid argument or unknown syscall number

---

## 5. ELF64 User-Space Bootstrap (`kernel/src/elf.rs`)

For M2, minimal `no_std` x86_64 user-mode test programs live under `user/` and are compiled as static PIE/fixed-base ELF64 binaries (`target/x86_64-unknown-none/release/`) and embedded into the boot ISO (either as Multiboot2 modules or linked into an init payload section):

1. **Strict ELF64 Validation:**
   * Verify ELF magic `\x7FELF`, `EI_CLASS = 2` (64-bit), `EI_DATA = 1` (little-endian), `e_machine = 0x3E` (`x86_64`), `e_type = ET_EXEC`.
   * Reject any `PT_LOAD` segment where `p_vaddr` or `p_vaddr + p_memsz` overflows, lies below `0x40_0000`, or enters kernel space (`>= 0x0000_8000_0000_0000`).
   * Reject any segment with both `PF_W` and `PF_X` set (**strict `W^X`**).
   * Reject `p_filesz > p_memsz`.
2. **Zeroed Mapping & Copy:**
   * Allocate zeroed 4 KiB physical frames for each page in `[p_vaddr, p_vaddr + p_memsz)`, copy `p_filesz` bytes, leave `.bss` zeroed, map into process `CR3` with `USER_ACCESSIBLE` + exact `W`/`NX` flags.
   * Allocate and map 64 KiB zeroed user stack with an unmapped 4 KiB guard page underneath.
3. **Entering Ring 3:**
   * Set `TSS.RSP0` to the process's dedicated 16 KiB kernel stack.
   * Switch `CR3` to the process PML4.
   * Push `SS (0x1B)`, `user RSP`, `RFLAGS (0x202)`, `CS (0x23)`, `entry RIP` and execute `iretq`.

---

## 6. M2 Exit Gate — Mandatory QEMU Adversarial Proof Suite

Milestone M2 is **not complete** until all six live QEMU tests execute in **real Ring 3 (`CPL=3`)** and pass in CI:

| Test ID | Ring 3 Program Behaviour | Required Kernel Enforcement Result |
| :--- | :--- | :--- |
| **M2-01** | Legitimate Ring 3 user program invokes `SYS_GET_PID` and `SYS_CONSOLE_WRITE` with a kernel-minted console capability, then calls `SYS_EXIT(0)` | Output appears on serial console; clean exit `0` recorded by kernel |
| **M2-02** | Adversarial Ring 3 program attempts to read a Ring 0 kernel virtual address | Hardware **`#PF`** (fault error code: user-mode access to supervisor page) terminates **only** the offending process; kernel stays alive and proceeds to M2-03 |
| **M2-03** | Adversarial Ring 3 program executes privileged `cli` / `hlt` instruction | Hardware **`#GP`** terminates **only** the offending process; kernel stays alive and proceeds to M2-04 |
| **M2-04** | Adversarial Ring 3 program calls `SYS_CONSOLE_WRITE` with a forged capability handle, a revoked handle, and an escalated capability via `SYS_CAP_DERIVE` | Kernel rejects all three with `-EACCES` / `-EPERM`; zero unauthorized console output |
| **M2-05** | Adversarial Ring 3 program passes a kernel address as `buf_ptr` to `SYS_CONSOLE_WRITE` (confused-deputy pointer attack) | Kernel rejects with `-EFAULT` before dereferencing |
| **M2-06** | Frame-zeroing verification: Process A writes `0xA5` across user memory and exits; kernel scrubs and frees frames; Process B allocates fresh memory | Process B observes strictly `0x00` bytes (zero cross-process memory leak) |
