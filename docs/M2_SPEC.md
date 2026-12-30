# Milestone M2 — Hardware-Enforced Ring 3 Execution & Isolation Specification

**Version:** `0.2.1` (Implementation Contract)  
**Target Architecture:** `x86_64` (QEMU `q35` / standard x86_64 PC with `+smep,+smap`).  
**Repository:** `ArnabIITP/aegis-kernel` (kept unchanged; old Fedora distribution remains private in `sentinel-atomic-linux`).  
**Engineering Principle:** Never accept a security guarantee merely because code compiles or QEMU boots. Every guarantee in this specification has an explicit enforcement mechanism and a dedicated test that proves it.

---

## 1. Goal, Qualification & Deferred Non-Goals

* **Goal:** Transition Aegis Kernel from a Ring 0 mechanism prototype (M1) to hardware-enforced Ring 3 (`CPL=3`) execution with Multiboot2 physical memory discovery, a higher-half kernel with the low identity map removed, verified physical frame scrubbing, IST-hardened exception handling, strict per-process `CR3` virtual memory (`W^X`), ELF64 loading, `SYSCALL`/`SYSRETQ` system calls, safe user-memory copying, and adversarial QEMU proof tests.
* **CI Qualification:** Earlier CI runs (including `52716853953`) verify **M1 regression checks only**. Milestone M2 is complete only when stages **M2-A through M2-F** pass their stage exit gates and CI prints `=== AEGIS_KERNEL_M2_PASS ===`.
* **Explicit Non-Goals (Deferred):**
  * Timer interrupts, real preemptive CPU context switching, and blocking IPC (**M3**).
  * Authority-based parent→descendant / cross-`CSpace` Capability Derivation Tree (CDT) revocation and capability transfer over IPC (**M3**).
  * UEFI bootloader, ACPI parsing, APIC/IOAPIC routing, SMP multi-core bring-up, and cross-core IPI TLB shootdowns (**M4**).
  * Isolated user-space hardware drivers and IOMMU DMA domains (**M5–M13**).

---

## 2. Physical Memory Discovery, Reservations & Non-Elidable Frame Scrubbing (M2-A)

### 2.1 Strict Multiboot2 Parser Validation
The hardcoded M1 test pool is replaced by Multiboot2 parsing (`kernel/src/boot/multiboot2.rs`) with strict bounds and overflow checks:

1. **Header Validation:** Verify `total_size >= 8`, `total_size % 8 == 0`, `total_size <= 16 MiB`, and `reserved == 0`.
2. **Tag Traversal:** Every tag must satisfy `tag.size >= 8`, `offset.checked_add(tag.size) <= Some(total_size)`, and 8-byte aligned advancement `((tag.size + 7) & !7)` with checked addition. Stop cleanly at the end tag (`type == 0`, `size == 8`).
3. **Memory Map Tag (`type == 6`):**
   * Validate `tag.size >= 16`, `entry_size >= 24`, and `entry_version == 0`.
   * Advance strictly by `entry_size` (never assume fixed 24-byte stride), bounded by `entry_offset.checked_add(entry_size) <= Some(tag.size)`.
   * Validate `base_addr.checked_add(length)` for every entry; reject/skip malformed overflowing entries.
   * Only entries with `entry_type == 1` (Available RAM) are collected as candidate usable RAM.
4. **Module Tags (`type == 3`):**
   * Validate `tag.size >= 16` and `mod_start <= mod_end`, plus checked bounds within discovered physical RAM.
   * Record each module's `[mod_start, mod_end)` and optional command-line string for M2-D ELF64 loading.

### 2.2 Mandatory Physical Memory Reservations
Because Multiboot2 `type == 1` (Available RAM) entries explicitly include RAM holding the kernel, Multiboot2 info structure, and loaded boot modules, the allocator **must** subtract all of the following reservations (rounded outward to 4 KiB page boundaries) **before** marking any frame free:

1. Low legacy memory: `0x0000_0000 .. 0x0010_0000` (first 1 MiB).
2. Kernel physical image: `[__kernel_phys_start .. __kernel_phys_end)`.
3. Multiboot2 info structure: `[mb2_phys_start .. mb2_phys_start + total_size)`.
4. Every Multiboot2 boot module: `[mod_start .. mod_end)`.
5. Bootstrap page tables, final master kernel page tables, frame-allocator bitmap storage, and kernel stacks.
6. Every non-`type 1` region reported by Multiboot2 (ACPI reclaimable/NVS, firmware reserved, MMIO holes, bad RAM).

### 2.3 HHDM Window Limit (>32 TiB Policy)
* `PHYS_MAP_BASE` uses `PML4[256..319]` (64 entries × 512 GiB = **32 TiB**).
* Define `PHYS_MAP_MAX_PHYS: u64 = 32 * 1024 * 1024 * 1024 * 1024` (`0x0000_2000_0000_0000`).
* If Multiboot2 reports usable physical memory above `PHYS_MAP_MAX_PHYS`, `M2-A` **explicitly clamps/truncates** discovered physical memory at `PHYS_MAP_MAX_PHYS`, logs `[WARN] Clamping physical RAM above 32 TiB HHDM window`, and never maps or allocates physical frames `>= PHYS_MAP_MAX_PHYS`.

### 2.4 Non-Elidable Physical Frame Zeroing & Release Lifecycle
`core::sync::atomic::compiler_fence` emits no machine instructions and **must not** be relied on as the zeroization mechanism.

* **Zeroization Primitive (`scrub_phys_frame(phys: u64)`):**
  * Maps through `PHYS_MAP_BASE + phys` as `*mut u64` (512 words = 4,096 bytes).
  * Overwrites every word using **`core::ptr::write_volatile`** (preventing compiler dead-store elimination), followed by a `core::sync::atomic::compiler_fence(Ordering::SeqCst)` strictly for ordering relative to subsequent allocator metadata updates.
  * In `debug_assertions` and test builds, performs a volatile read-back assertion confirming all 512 words equal `0`.
* **Allocation:** `KernelMemory::alloc_zeroed_frame()` allocates from `FrameAllocator` and runs `scrub_phys_frame(phys)` before returning.
* **User Frame Release Lifecycle (Strict Order):**
  `Unmap PTE` → `invlpg(vaddr)` → `scrub_phys_frame(phys)` → `FrameAllocator::deallocate(phys)`.
  *(Note: In M4 SMP, an IPI cross-core TLB shootdown is required between `Unmap PTE` and `scrub_phys_frame`.)*

---

## 3. Virtual Address-Space Layout & Higher-Half Transition (M2-A / M2-C)

All boundaries are defined as single-source constants in `crates/aegis-abi/src/layout.rs`. A numerical address inside `[USER_MIN_ADDR, USER_MAX_ADDR]` is **never** assumed to be mapped.

| Constant | Virtual Address / Range | Mapping & Protection |
| :--- | :--- | :--- |
| `USER_NULL_GUARD` | `0x0000_0000_0000_0000 .. 0x0000_0000_003F_FFFF` | Unmapped (4 MiB null-deref guard) |
| `USER_MIN_ADDR` | `0x0000_0000_0040_0000` | Lowest permitted Ring 3 virtual address |
| `USER_ELF_MAX_ADDR` | `0x0000_3FFF_FFFF_FFFF` | Upper bound for `PT_LOAD` ELF segments |
| `USER_RESERVED_GAP` | `0x0000_4000_0000_0000 .. 0x0000_7FFF_BFFE_EFFF` | Unmapped in M2 (reserved for future `mmap`) |
| `USER_STACK_GUARD` | `0x0000_7FFF_BFFE_F000 .. 0x0000_7FFF_BFFE_FFFF` | Unmapped 4 KiB stack-overflow guard page |
| `USER_STACK_BOTTOM` | `0x0000_7FFF_BFFF_0000` | Initial 64 KiB Ring 3 stack (`R+W+NX`, `USER=1`) |
| `USER_STACK_TOP` | `0x0000_7FFF_C000_0000` | Initial user `RSP` (16-byte aligned) |
| `USER_MAX_ADDR` | `0x0000_7FFF_FFFF_EFFF` | Highest valid user byte (top canonical page kept unmapped) |
| *Non-canonical hole* | `0x0000_8000_0000_0000 .. 0xFFFF_7FFF_FFFF_FFFF` | Hardware-invalid canonical gap |
| `PHYS_MAP_BASE` | `0xFFFF_8000_0000_0000` (`PML4[256..319]`) | 32 TiB Higher-Half Direct Map (`R+W+NX`, `USER=0`) |
| `KERNEL_STACK_BASE` | `0xFFFF_A000_0000_0000` (`PML4[320]`) | Guard-paged kernel & IST stacks (4 KiB guard + 16 KiB `R+W+NX`, `USER=0`) |
| `KERNEL_VIRT_OFFSET` | `0xFFFF_FFFF_8000_0000` (`PML4[511]`) | Kernel higher-half image (`-C code-model=kernel`, VMA `0xFFFF_FFFF_8010_0000`, LMA `0x0010_0000`) |

### Higher-Half Transition & Pre-Removal Proof
1. `kernel/linker.ld` links the kernel at physical LMA `0x0010_0000` and virtual VMA `0xFFFF_FFFF_8010_0000`, aligning `.text`, `.rodata`, `.data`, and `.bss` to 4 KiB boundaries and exporting `__text_start/end`, `__rodata_start/end`, `__data_start/end`, `__bss_start/end`, `__kernel_phys_start/end`.
2. `boot.S` builds temporary bootstrap tables mapping `PML4[0]` (low 1 GiB identity map for the mode switch), `PML4[511]` (`KERNEL_VIRT_OFFSET` → phys `0..1 GiB`), and `PML4[256]` (temporary 1 GiB HHDM), enables PAE + `EFER.LME` + `EFER.NXE` + `CR0.WP` + `CR0.PG`, far-jumps to 64-bit mode, and branches to higher-half `kmain_high`.
3. **Mandatory Pre-Removal Checklist (Verified Before Removing `PML4[0]`):**
   * Current `RIP` is confirmed `>= KERNEL_VIRT_OFFSET`.
   * Current `RSP` is switched to a higher-half kernel stack (`>= KERNEL_VIRT_OFFSET`).
   * `GDTR.base` and `IDTR.base` are reloaded with higher-half virtual addresses (`>= KERNEL_VIRT_OFFSET`).
   * Multiboot2 info structure and all boot-module metadata are translated to `PHYS_MAP_BASE + phys` and verified readable through the new HHDM mapping.
   * The final master kernel PML4 maps `.text` (`R+X`), `.rodata` (`R+NX`), `.data`/`.bss` (`R+W+NX`) at 4 KiB granularity (all `USER=0`), maps discovered physical RAM (clamped to 32 TiB) at `PHYS_MAP_BASE`, pre-allocates PDPTs for `PML4[256..511]`, and leaves `PML4[0..255]` **completely zeroed**.
4. Load the final master kernel PML4 into `CR3` and verify via serial output that the kernel runs cleanly with `PML4[0]` unmapped.
5. Every per-process PML4 zero-initializes `PML4[0..255]` and copies `PML4[256..511]` from the master kernel PML4.

---

## 4. Privilege, GDT, TSS/IST, SMEP/SMAP & Normalized Exception Architecture (M2-B)

### 4.1 GDT & TSS/IST Layout
| Selector | Entry | DPL | Purpose |
| :--- | :--- | :--- | :--- |
| `0x00` | Null | — | Mandatory |
| `0x08` | Kernel Code 64-bit | 0 | `IA32_STAR[47:32] = 0x08` |
| `0x10` | Kernel Data | 0 | `SYSCALL` loads `SS = 0x08 + 8 = 0x10` |
| `0x18` | User Data (`0x1B` RPL=3) | 3 | `IA32_STAR[63:48] = 0x10` → `SYSRETQ` loads `SS = (0x10 + 8) \| 3 = 0x1B` |
| `0x20` | User Code 64-bit (`0x23` RPL=3) | 3 | `SYSRETQ` loads `CS = (0x10 + 16) \| 3 = 0x23` |
| `0x28` | 64-bit TSS (16 bytes, `0x28..0x37`) | 0 | `RSP0` + dedicated guard-paged `IST1..IST5` stacks |

**Dedicated IST Assignments (each 16 KiB stack backed by a 4 KiB unmapped guard page):**
* **`IST1` → `#DF` (Vector 8, Double Fault)**
* **`IST2` → `NMI` (Vector 2, Non-Maskable Interrupt)**
* **`IST3` → `#MC` (Vector 18, Machine Check Exception)**
* **`IST4` → `#DB` (Vector 1, Debug Exception)**
* **`IST5` → `#GP` (Vector 13, General Protection Fault — protects the `SYSCALL`/`SYSRETQ` transition window)**

### 4.2 SMEP & SMAP Policy (Including Saved `RFLAGS.AC` Clearing)
* Detect via `CPUID.(EAX=07H, ECX=0H)`: `EBX[7]` (SMEP) and `EBX[20]` (SMAP). Enable `CR4.SMEP` (bit 20) and `CR4.SMAP` (bit 21) when supported; keep `CR4.FSGSBASE = 0` in M2 so Ring 3 cannot write arbitrary `GS_BASE`.
* QEMU CI invokes `-cpu qemu64,+smep,+smap` and asserts `SMEP=on SMAP=on` on boot.
* Keep live `RFLAGS.AC = 0` throughout Ring 0 except strictly around the memory-copy instructions inside `__aegis_user_copy` (`STAC` immediately before, `CLAC` immediately after).
* **Critical `iretq` `AC` Rule:** Every exception entry stub clears live `AC` via `CLAC` (when SMAP is enabled) and `IA32_FMASK` clears `AC` on `SYSCALL`. Because `iretq` restores `RFLAGS` from the saved exception stack frame, when the `#PF` handler redirects a kernel user-copy fault to `__aegis_user_copy_fault`, the handler **MUST clear bit 18 (`AC`) in `frame.rflags`** (`frame.rflags &= !(1 << 18)`) before `iretq`. `__aegis_user_copy_fault` performs zero memory accesses, executes `clac` defensively, returns `-EFAULT`, and leaves `AC == 0`.

### 4.3 Exact Hardware vs. Normalized Exception Frame
In 64-bit Long Mode (IA-32e), the CPU unconditionally pushes `SS, RSP, RFLAGS, CS, RIP` (aligning `RSP` down to 16 bytes before pushing `SS`), and pushes a 64-bit error code **only** for vectors `8, 10, 11, 12, 13, 14, 17, 21, 29, 30`. However:
* **Privilege-changing traps (Ring 3 → Ring 0, non-IST):** CPU switches `RSP` to `TSS.RSP0`; `CS & 3 == 3`, `SS == 0x1B`.
* **Same-privilege traps (Ring 0 → Ring 0, non-IST):** CPU stays on the current kernel `RSP` (aligned down to 16 bytes); `CS & 3 == 0`; `SS` may be `0x00` or `0x10`.
* **IST-backed traps (`#DF`, `NMI`, `#MC`, `#DB`, `#GP`):** CPU unconditionally switches `RSP` to `TSS.ISTn` regardless of prior CPL or user `RSP`.

Assembly entry stubs normalize **every** exception into one exact `#[repr(C)]` `ExceptionFrame` (22 `u64` words = 176 bytes, preserving 16-byte System V ABI alignment on entry to `rust_exception_dispatch`):

```rust
#[repr(C)]
pub struct ExceptionFrame {
    // Saved GPRs (pushed by common stub)
    pub r15: u64, pub r14: u64, pub r13: u64, pub r12: u64,
    pub r11: u64, pub r10: u64, pub r9:  u64, pub r8:  u64,
    pub rbp: u64, pub rdi: u64, pub rsi: u64, pub rdx: u64,
    pub rcx: u64, pub rbx: u64, pub rax: u64,
    // Normalized metadata (pushed by per-vector stub)
    pub did_swapgs: u64, // 1 if entry stub executed swapgs, else 0
    pub vector:     u64, // Exception/interrupt vector number
    pub error_code: u64, // Hardware error code, or synthetic 0
    // Hardware-pushed 64-bit interrupt frame
    pub rip:    u64,
    pub cs:     u64,
    pub rflags: u64,
    pub rsp:    u64,
    pub ss:     u64,
}
```
*(23 `u64` words = 184 bytes; stub pushes 1 alignment padding word or adjusts `rsp` by 8 before `call` so `rsp % 16 == 0` at `call` site.)*

### 4.4 Normal vs. Paranoid `GS_BASE` Entry Protocol
* **Standard Ring 3/0 Entry Paths (non-IST exceptions such as `#PF`, `#UD`, `#BP`):** Check `(frame.cs & 3) == 3`; execute `swapgs` and set `did_swapgs = 1` iff entered from Ring 3.
* **Paranoid IST Entry Paths (`NMI`, `#MC`, `#DB`, `#DF`, `#GP`):** Because these can fire inside the `SYSCALL`/`SYSRETQ` transition window where `CS` is Ring 0 (`0x08`) while `GS` is still or already user GS, `(frame.cs & 3)` is **unreliable**. Instead:
  1. Save `rax, rcx, rdx` on the IST stack and read `IA32_GS_BASE` (`MSR 0xC000_0101`).
  2. Compare the 64-bit `GS_BASE` value against `&PER_CPU_DATA` (higher-half canonical address).
  3. If `GS_BASE != &PER_CPU_DATA`, execute `swapgs` and set `did_swapgs = 1`; otherwise set `did_swapgs = 0`.
  4. On exit (if returning via `iretq`), check `did_swapgs`: execute `swapgs` iff `did_swapgs == 1`.
* **Exception Disposition:**
  * `#DF`, `NMI`, `#MC`: log registers on dedicated IST stack; halt cleanly (`#MC`/`#DF` fatal).
  * `#PF`: (1) if Ring 0 and `rip` is in `[__aegis_user_copy_start, __aegis_user_copy_end)`: set `frame.rip = __aegis_user_copy_fault`, clear `frame.rflags &= !(1 << 18)` (AC), and `iretq`; (2) if Ring 3: log PID/`CR2`/`RIP`/error code, terminate only the offending process, resume kernel harness; (3) otherwise fatal kernel panic.
  * `#GP` (`IST5`): if Ring 3 **OR** if `frame.rip == __aegis_sysretq_inst` (fault on `sysretq`), log and terminate only the offending user process (restoring kernel stack/CR3); otherwise fatal kernel panic.

---

## 5. `SYSCALL` / `SYSRETQ` Safe Transition & User-Memory Copy (M2-C / M2-E)

`TSS.RSP0` is used only by IDT hardware interrupts/exceptions. `SYSCALL`/`SYSRETQ` transitions use `PerCpuData` via `IA32_KERNEL_GS_BASE`:

```rust
#[repr(C)]
pub struct PerCpuData {
    pub kernel_syscall_rsp: u64, // offset +0:  current process's guard-paged kernel stack top
    pub user_rsp_scratch:   u64, // offset +8:  temporary untrusted user RSP slot
    pub current_pid:        u64, // offset +16
}
```
* **MSRs:** `IA32_EFER |= SCE | NXE`; `IA32_STAR = (0x0010 << 48) | (0x0008 << 32)`; `IA32_LSTAR = syscall_entry`; `IA32_FMASK = 0x47700` (clears `IF | TF | DF | IOPL | NT | AC`).
* Before entering Ring 3: `IA32_GS_BASE = 0`, `IA32_KERNEL_GS_BASE = &PER_CPU_DATA`.

### 5.1 Entry & Hardened Return Sequence
1. `syscall_entry`: `swapgs` → `mov gs:[8], rsp` → `mov rsp, gs:[0]` → `cld` → push `SyscallFrame` (user `RSP`, `RCX`=`RIP`, `R11`=`RFLAGS`, GPRs) → `call syscall_dispatch`.
2. **Pre-Return Validation Gate (Executed in Ring 0 Before Returning):**
   * **Executable User `RIP` Check:** Verify `frame.rcx` is canonical, `USER_MIN_ADDR <= rcx <= USER_MAX_ADDR`, **and** walk the current process's page tables to verify the page containing `rcx` is mapped `PRESENT | USER_ACCESSIBLE` with `NO_EXECUTE == 0`.
   * **Writable User Stack Check:** Verify `frame.user_rsp` is canonical, `USER_MIN_ADDR <= user_rsp <= USER_MAX_ADDR`, **and** walk the current process's page tables to verify the active stack page (`user_rsp.saturating_sub(8)` when `user_rsp > USER_MIN_ADDR`) is mapped `PRESENT | USER_ACCESSIBLE | WRITABLE | NO_EXECUTE`.
   * **RFLAGS Sanitization:** `frame.r11 = (frame.r11 & 0x0CD5) | 0x202` (preserves arithmetic flags, enforces `IF=1`, strips `TF/IOPL/NT/AC/RF/VM`).
   * **Failure Action:** If any validation fails, **never** execute `sysretq`; terminate the process cleanly in Ring 0.
3. **Return Window Safety:** Restore GPRs, `r11`, `rcx`, then (with `IF=0`) execute `mov rsp, user_rsp; swapgs; __aegis_sysretq_inst: sysretq`. If an `NMI`, `#MC`, `#DB`, or `#GP` arrives anywhere in those three instructions, the CPU switches immediately to its dedicated guard-paged **IST stack** (`IST2`/`IST3`/`IST4`/`IST5`—never touching the user stack) and paranoid `GS_BASE` inspection establishes the exact active `GS`. (Any altered-context return path may alternatively return via `iretq`, which atomically restores `RIP/CS/RFLAGS/RSP/SS`.)

### 5.2 Fault-Safe `copy_from_user` & `copy_to_user`
1. Reject `len > 4096` with `-EINVAL`; if `len == 0`, return `Ok(())`.
2. Checked arithmetic: `last = ptr.checked_add((len - 1) as u64).ok_or(EFAULT)?;`.
3. Bounds check: require `ptr >= USER_MIN_ADDR && last <= USER_MAX_ADDR`, else `-EFAULT`.
4. Page-table walk across **every** 4 KiB page covering `[ptr, last]`: require `PRESENT | USER_ACCESSIBLE` at every paging level, and additionally `WRITABLE` on every leaf PTE for `copy_to_user`, else `-EFAULT`.
5. Execute byte copy inside `__aegis_user_copy` bracketed by `STAC`/`CLAC` (when SMAP active) and covered by the `#PF` fixup table (which clears saved `frame.rflags.AC` before `iretq`).

---

## 6. Syscall ABI v0.2.1, Capability Rules & IPC Semantics (M2-E)

**Shared Crate:** `crates/aegis-abi` (`rax` = syscall number, `rdi/rsi/rdx/r10/r8/r9` = args, signed `rax` = result or negative `Errno`: `-EPERM`, `-ENOENT`, `-EAGAIN`, `-ENOMEM`, `-EACCES`, `-EFAULT`, `-EINVAL`, `-EMSGSIZE`). `CSpace::mint()` is strictly kernel-private and never exposed to Ring 3.

**Consistent Rights Naming:** Uses `Rights::GRANT` (matching existing M1 `crates/aegis-core/src/capability.rs`). `Rights::REVOKE` remains reserved for M3 CDT cross-process revocation.

| ID | Syscall | M2 Semantics & Edge-Case Rules |
| :--- | :--- | :--- |
| `0` | `SYS_EXIT(code)` | Terminates process; releases all user pages via `Unmap → invlpg → scrub_phys_frame → free`. |
| `1` | `SYS_YIELD()` | Voluntary yield (returns `0` in M2; invokes preemptive scheduler in M3). |
| `2` | `SYS_CONSOLE_WRITE(cap, buf, len)` | Requires `Console` + `Rights::WRITE`; copies via `copy_from_user`; writes to serial; returns bytes written. |
| `3` | `SYS_CAP_DERIVE(cap, rights_mask)` | Requires `Rights::GRANT` on `cap`. Attenuation-only: rejects any bit in `rights_mask` not set in `cap.rights` with `-EPERM`; mints attenuated handle in caller's `CSpace`. |
| `4` | `SYS_CAP_DROP(cap)` | Self-removal: removes `cap` from caller's own `CSpace` (requires valid handle; no `Rights::REVOKE` needed). |
| `5` | `SYS_IPC_SEND(cap, buf, len)` | Requires `Endpoint` + `Rights::SEND`. Rejects `len > 256` (`-EINVAL`), full queue (`-EAGAIN`). Calls `copy_from_user` *before* enqueuing so `-EFAULT` never mutates queue state. |
| `6` | `SYS_IPC_RECV(cap, buf, max_len)` | Requires `Endpoint` + `Rights::RECV`. Empty queue → `-EAGAIN`. Peeks head: if `msg.len > max_len`, returns **`-EMSGSIZE` without popping or truncating**. Calls `copy_to_user` *before* popping so `-EFAULT` preserves the queued message. Returns exact bytes copied. |
| `7` | `SYS_GET_PID()` | Returns caller's PID. |

*(Authority-based `SYS_CAP_REVOKE` with Capability Derivation Tree cross-process cascading revocation is intentionally scoped to M3 alongside capability delegation.)*

---

## 7. Strict ELF64 Loader & Page-Granularity `W^X` (M2-D)

1. Validate ELF64 header: magic `\x7FELF`, 64-bit, little-endian, `ET_EXEC`, `EM_X86_64`, `e_phentsize == 56`, `1 <= e_phnum <= 32`, checked `e_phoff + e_phnum * 56 <= file_len`.
2. For each `PT_LOAD` segment:
   * Checked `p_offset + p_filesz <= file_len`, `p_filesz <= p_memsz`, `p_memsz > 0`.
   * Checked `p_vaddr + p_memsz` without overflow; page-rounded range strictly within `[USER_MIN_ADDR, USER_ELF_MAX_ADDR]`.
   * **`p_align` Validation:** `p_align == 0`, `p_align == 1`, or `p_align.is_power_of_two()`. Whenever `p_align > 1`, verify full congruence **`(p_offset % p_align) == (p_vaddr % p_align)`** (reject mismatch with `ElfError::MisalignedSegment`).
   * **Strict `W^X`:** Reject any segment with both `PF_W` and `PF_X`.
   * **No Page Overlap:** Reject any two `PT_LOAD` segments whose rounded 4 KiB page ranges overlap.
3. Verify `e_entry` lies strictly inside an executable (`PF_X`) `PT_LOAD` segment `[p_vaddr, p_vaddr + p_memsz)`.
4. Kernel `map_user_page()` independently rejects `WRITABLE && EXECUTABLE` or remapping an occupied PTE without unmap.
5. Map zeroed frames, copy `p_filesz` (leaving `.bss` zeroed), map 64 KiB user stack + unmapped guard page, and enter Ring 3 via `iretq` (`CS = 0x23`, `SS = 0x1B`, `RFLAGS = 0x202`, `RSP = USER_STACK_TOP`, `RIP = e_entry`).

---

## 8. Staged Implementation Sequence & Exit Gates (M2-A → M2-F)

| Stage | Scope | Mandatory Exit Condition |
| :--- | :--- | :--- |
| **M2-A** | Multiboot2 validated parser, physical reservations, 32 TiB HHDM clamp, higher-half `linker.ld`/`boot.S` transition, final 4 KiB W^X master PML4, volatile frame scrubbing. | Kernel executes in higher half with `PML4[0]` low identity mapping removed; host tests verify Multiboot2 validation & reservation subtraction. |
| **M2-B** | GDT, 64-bit TSS, `IST1..IST5`, guard-paged stacks, SMEP/SMAP (`-cpu qemu64,+smep,+smap`), normalized `ExceptionFrame`, paranoid `GS_BASE`, saved `AC` clearing. | Kernel boots with `SMEP=on SMAP=on` and survives correctly handled user-origin and injected exception tests. |
| **M2-C** | Per-process PML4 creation/teardown, `W^X` page mapper, `Unmap → invlpg → scrub → free` lifecycle, fault-safe `copy_from_user`/`copy_to_user` (`STAC`/`CLAC` + `#PF` fixup). | User processes cannot access supervisor mappings or improperly mapped memory; `#PF` fixup returns `-EFAULT` with `AC=0`. |
| **M2-D** | Strict ELF64 loader (with full `p_align` congruence + overlap/W^X unit tests), user stack construction, Ring 3 entry via `iretq`. | A separately compiled ELF64 user executable runs at hardware `CPL=3`. |
| **M2-E** | `crates/aegis-abi`, `PerCpuData`, `SYSCALL`/`SYSRETQ` entry/validation/return, syscalls `0..7`, `Rights::GRANT` derivation, `SYS_CAP_DROP`, non-truncating IPC. | Ring 3 user programs communicate with the kernel strictly through the documented ABI. |
| **M2-F** | Full adversarial verification suite (`M2-01`–`M2-06`, full user-pointer attack matrix, capability/IPC abuse, fault recovery, deterministic physical frame reuse `P_B == P_A`). | CI prints `=== AEGIS_KERNEL_M2_PASS ===` only after every required test passes. |

### `M2-F` Mandatory Adversarial Proof Suite
* **`M2-01` (Ring 3 Happy Path):** Legitimate Ring 3 ELF invokes `SYS_GET_PID`, writes via kernel-minted console cap, and calls `SYS_EXIT(0)`.
* **`M2-02` (Kernel Memory Access):** Ring 3 dereferences `KERNEL_VIRT_OFFSET` → `#PF` terminates only attacker; kernel continues.
* **`M2-03` (Privileged Instruction):** Ring 3 executes `cli`/`hlt` → `#GP` (`IST5`) terminates only attacker; kernel continues.
* **`M2-04` (Capability & IPC Abuse):** Forged handle (`-EACCES`), dropped handle (`-EACCES`), `SYS_CAP_DERIVE` escalation (`-EPERM`), and short-buffer `SYS_IPC_RECV` (`-EMSGSIZE`, intact message verified on retry).
* **`M2-05` (Expanded User-Pointer Matrix across `CONSOLE_WRITE`, `IPC_SEND`, `IPC_RECV`):**
  1. Valid mapped user buffer → Accepted.
  2. Kernel-space address → `-EFAULT`.
  3. Unmapped user address → `-EFAULT`.
  4. Read-only destination buffer (`.rodata` to `SYS_IPC_RECV`) → `-EFAULT`.
  5. Cross-page buffer straddling mapped → unmapped page → `-EFAULT`, kernel survives with `AC == 0`.
  6. Pointer arithmetic overflow (`u64::MAX - 8, len = 32`) → `-EFAULT` / `-EINVAL`.
* **`M2-06` (Deterministic Physical Frame Scrub & Reuse):** Kernel records exact physical frame `P_A` mapped to Process A's writable page; Process A writes `0xA5` across all 4,096 bytes and exits; kernel runs `Unmap → invlpg → scrub_phys_frame → free`; kernel maps **`P_B == P_A`** (explicitly asserted!) to Process B; Process B verifies all 4,096 bytes equal `0x00` and exits `0`.
