# AegisOS — Independent Capability-Microkernel OS (Milestone M1 Prototype)

> **Repository Status:** Currently hosted at `ArnabIITP/aegis-kernel` while the architecture specification and early kernel milestones are finalized. The older Fedora Atomic Linux prototype has been moved privately to `sentinel-atomic-linux` and is not part of AegisOS.
>
> **Honest Scope (Milestone M1):** This repository currently implements **M1 — an independent bare-metal boot and kernel-mechanism prototype** for `x86_64` in Rust (`no_std`) and assembly (zero Linux, zero Fedora). It boots standalone in QEMU, traps interrupts, and exercises core data structures in **Ring 0**. It does **not** yet implement hardware-enforced Ring 3 process isolation, per-process virtual address spaces, physical frame zeroing, preemptive CPU context switching, drivers, or a desktop environment. Those begin in **Milestone M2**.

---

## Accurate M1 Implementation Status

| Component | Implemented in M1 (Verified in QEMU / `cargo test`) | Not Yet Implemented (Scheduled) |
| :--- | :--- | :--- |
| **Boot (`kernel/src/boot.S`)** | Multiboot2 header, 32-bit→64-bit Long Mode transition, 1 GiB identity-mapped 2 MiB pages, 64-bit Ring 0 GDT | UEFI bootloader, firmware memory-map parsing, ACPI/SMP (M4) |
| **Traps (`kernel/src/idt.rs`)** | 256-entry `x86_64` IDT (`lidt`), `#BP` (`int3`) and `int 0x80` trap demonstrations, COM1 UART serial driver | Ring 3 TSS/IST stacks, `syscall`/`sysret` ABI, `#PF`/`#GP` per-process fault containment (M2) |
| **Memory (`crates/aegis-core/src/memory.rs`)** | 4 KiB physical frame **allocation bitmap** with bounds, alignment, and double-free rejection | Actual physical frame zeroing (`memset`), per-process `CR3` page tables, `W^X` mapping (M2) |
| **Capabilities (`crates/aegis-core/src/capability.rs`)** | In-memory `CSpace` table, generation tags, attenuation-only `derive()`, and `revoke()` data structures | Kernel-enforced Ring 0 / Ring 3 boundary restricting `mint()` from unprivileged callers (M2–M3) |
| **IPC (`crates/aegis-core/src/ipc.rs`)** | Bounded ring-buffer endpoint queues gated by `CSpace::verify()` in software | Cross-address-space zero-copy / register-fastpath IPC between isolated Ring 3 processes (M3) |
| **Scheduler (`crates/aegis-core/src/scheduler.rs`)** | Task table (`Supervisor`, `DriverDomain`, `UserTask`), round-robin selection, and state-transition fault/restart model | Real CPU register context switching and timer-driven preemptive scheduling (M3) |

---

## Specifications & Governance Documents

1. **[Architecture Blueprint v0.2 (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)** — Six-layer OS architecture, product scope (Areas A–H), design principles, library-reuse policy, and performance budget methodology.
2. **[Official Milestone Roadmap M1–M14 (`docs/ROADMAP.md`)](docs/ROADMAP.md)** — Test-gated engineering milestones from bare-metal bootstrap through Ring 3 isolation, virtual hardware, desktop shell, browser integration, physical laptops, and public Alpha.
3. **[Kernel & OS Threat Model (`docs/THREAT_MODEL.md`)](docs/THREAT_MODEL.md)** — Trust boundaries, capability invariants, IOMMU/DMA isolation requirements, failure modes, and explicit non-claims.
4. **[Milestone M2 Implementation Specification (`docs/M2_SPEC.md`)](docs/M2_SPEC.md)** — Implementation-ready specification for Ring 3 execution, GDT/TSS/IST, per-process `CR3` virtual memory + verified frame zeroing, `syscall`/`sysret` ABI v0.1, kernel-enforced capability boundary, ELF64 loader, and QEMU adversarial exit criteria.

---

## Building & Running M1 Locally

```bash
# 1. Run host unit & data-structure tests (zero clippy warnings enforced)
cargo test -p aegis-core
cargo clippy -p aegis-core --all-targets -- -D warnings

# 2. Build bare-metal x86_64 kernel ELF + standalone bootable Multiboot2 ISO
./scripts/build-iso.sh

# 3. Boot Aegis Kernel in QEMU (asserts exit code 33 & AEGIS_KERNEL_QEMU_BOOT_PASS)
./scripts/run-qemu.sh
```
