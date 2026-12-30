# Aegis Kernel — Independent Bare-Metal Capability Microkernel (Research OS)

**Aegis Kernel** is a genuinely independent, from-scratch operating system kernel written in **bare-metal Rust (`no_std`)** and x86_64 assembly.

* **Zero Linux.**
* **Zero Fedora.**
* **Zero inherited kernel, drivers, or userspace.**

It boots directly on x86_64 hardware/QEMU via **Multiboot2** as its own standalone `.iso` (`aegis-kernel.iso`), initializes its own 64-bit Long Mode paging, GDT, IDT, 16550 UART serial driver, physical frame allocator, capability-based security engine, bounded IPC router, and isolated task scheduler.

> **Honest Scope (Research Prototype — Phase 8):** This is a verified early-stage independent kernel prototype, **not** a consumer desktop OS. It does not yet include physical Wi-Fi/GPU drivers, a GUI compositor, a persistent disk filesystem, or Linux/Windows application compatibility. Those layers are explicitly out of scope until the microkernel core, hardware ring-3 isolation, and virtualized driver domains are proven.

---

## Architecture & Trust Model

| Layer | Implementation in `aegis-kernel` | Guarantee |
| :--- | :--- | :--- |
| **Bootstrap (`kernel/src/boot.S`)** | Multiboot2 header + 32-bit→64-bit Long Mode transition, 1 GiB identity-mapped 2 MiB page tables, NXE/PAE enabled | Boots standalone via GRUB2 ISO (`aegis-kernel.iso`) with zero external OS dependency |
| **Hardware Traps (`kernel/src/idt.rs`)** | 256-entry x86_64 Interrupt Descriptor Table (`lidt`), `#BP` (`int3`), `#DE`, `#GP`, `#PF`, and `int 0x80` syscall gate | Live hardware interrupt & exception trapping verified in QEMU |
| **Memory Manager (`crates/aegis-core/src/memory.rs`)** | Bitmap physical 4 KiB frame allocator with zero-on-allocate, zero-on-free, double-free rejection, and bounds checking | Prevents physical memory disclosure and allocator corruption |
| **Capability Engine (`crates/aegis-core/src/capability.rs`)** | Unforgeable capability handles (object ID + generation counter + rights bitmask) per isolated task CSpace | **Zero ambient authority:** attenuation-only derivation (cannot escalate rights) + instant cascading revocation |
| **IPC Router (`crates/aegis-core/src/ipc.rs`)** | Bounded, capability-gated message endpoints requiring explicit `SEND` / `RECV` rights | Rejects forged tokens, revoked tokens, and insufficient-rights calls |
| **Task Scheduler (`crates/aegis-core/src/scheduler.rs`)** | Round-robin isolated task table with `Supervisor`, `DriverDomain`, and `UserTask` domains + fault recovery | Isolated driver faults terminate and restart only that driver domain without crashing the kernel |

---

## Verified CI Gates (Every Commit)

1. **Host Unit & Adversarial Security Suite (`cargo test`):** Tests capability forgery rejection, privilege escalation denial, cascading revocation, double-free detection, IPC bounds, and driver-crash recovery.
2. **Bare-Metal Compilation (`x86_64-unknown-none`) & Standalone ISO Assembly:** Assembles `boot.S` (`nasm -f elf64`), compiles `kernel` as a `no_std` staticlib, links `aegis-kernel.elf` via custom `linker.ld`, and builds `aegis-kernel.iso` via `grub-mkrescue`.
3. **Live QEMU Boot Verification:** Boots `aegis-kernel.iso` directly inside `qemu-system-x86_64`, executes live `int3` breakpoint trap, `int 0x80` syscall trap, allocator checks, capability/IPC adversarial denials, and driver fault restart, asserting `=== AEGIS_KERNEL_QEMU_BOOT_PASS ===` and QEMU ISA debug-exit status `33`.

---

## Building & Booting Locally

```bash
# 1. Run host unit & adversarial security tests
cargo test -p aegis-core

# 2. Build bare-metal x86_64 kernel ELF + standalone bootable ISO
./scripts/build-iso.sh

# 3. Boot Aegis Kernel in QEMU (serial console output)
./scripts/run-qemu.sh
```

## Documentation
* **[Kernel Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)**
* **[Threat Model & Trust Boundaries (`docs/THREAT_MODEL.md`)](docs/THREAT_MODEL.md)**
* **Companion Fedora-based distribution track:** [`ArnabIITP/aegis-os`](https://github.com/ArnabIITP/aegis-os)
