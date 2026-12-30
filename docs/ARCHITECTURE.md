# Aegis Kernel — Architecture Specification

## 1. Design Thesis
Aegis Kernel is an independent, memory-safe **capability microkernel** targeting x86_64. Only five primitives belong in privileged Ring 0:
1. CPU trap, interrupt, and syscall dispatch (`idt.rs`)
2. Physical memory frame accounting and address-space isolation (`memory.rs`)
3. Unforgeable capability tables (`capability.rs`)
4. Bounded synchronous/ring-buffer IPC (`ipc.rs`)
5. Preemptive/cooperative task scheduling and fault containment (`scheduler.rs`)

Device drivers, filesystems, network stacks, and application runtimes are intentionally excluded from Ring 0 and will execute as isolated unprivileged driver/service domains holding only the minimum capability tokens required for their hardware resources.

## 2. Boot Sequence
```text
Firmware / QEMU BIOS
  └─► GRUB2 (Multiboot2 loader from standalone aegis-kernel.iso)
        └─► boot.S (32-bit protected mode)
              ├─ Verify Multiboot2 magic (0x36d76289)
              ├─ Initialize 64 KiB bootstrap stack
              ├─ Build 4-level page tables (PML4 -> PDPT -> PD, 1 GiB identity mapped)
              ├─ Enable PAE (CR4.PAE), Long Mode & NXE (IA32_EFER), Paging (CR0.PG)
              ├─ Load 64-bit GDT and far-jump to long_mode_start
              └─► kmain(multiboot_magic, multiboot_info_ptr) [Rust no_std]
                    ├─ Initialize COM1 16550 UART serial console
                    ├─ Load x86_64 IDT (256 vectors) + verify live int3 & int 0x80 traps
                    ├─ Initialize Bitmap Physical Frame Allocator (zero-on-alloc/free)
                    ├─ Spawn Supervisor, DriverDomain, and UserTask isolated CSpaces
                    ├─ Execute live capability forgery, escalation & revocation adversarial tests
                    └─ Demonstrate isolated driver crash & Supervisor restart
```

## 3. Incremental Milestone Roadmap (Phase 8 Sub-Milestones)
* **M1 (Implemented & CI-Verified):** Bare-metal Multiboot2 boot, 64-bit paging, UART serial, IDT traps (`int3`, `int 0x80`), physical frame allocator, capability table, bounded IPC router, task scheduler, driver fault recovery, standalone `.iso` + QEMU CI gate.
* **M2 (Next):** Hardware TSS + Ring 3 user-mode code/data segments, per-process PML4 page tables, timer IRQ (PIT/APIC) preemptive preemption, and real ELF64 user-mode binary loader.
* **M3:** VirtIO-blk and VirtIO-net user-space driver domains using IOMMU/DMA capability grants.
* **M4:** Minimal capability-based VFS service and WASI/POSIX translation server in user space.
