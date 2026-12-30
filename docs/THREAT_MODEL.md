# AegisOS — Kernel & System Threat Model

**Version:** 0.2  
**Scope:** Covers both the honest current state of Milestone M1 and the mandatory security invariants required from Milestone M2 through M14.

---

## 1. Trust Boundaries

### Current Boundary (Milestone M1 — Prototype Only)
* All code in M1 executes in **Ring 0** inside a single identity-mapped address space.
* `FrameAllocator` tracks allocation bitmaps in RAM and does **not** yet zero physical page contents.
* `CSpace::mint()` is a public Rust API protected only by documentation comment; no hardware privilege separation prevents callers from invoking it yet.
* `Scheduler` tracks task state without performing CPU register context switching.
* **Conclusion:** M1 proves bare-metal boot and data-structure logic only. It provides **no** runtime security isolation yet.

### Target Hardware-Enforced Boundaries (Milestone M2+)
1. **Ring 0 Microkernel (TCB):** Only CPU traps, virtual-memory/page-table management, capability tables, IPC routing, preemptive scheduling, interrupt dispatch, and IOMMU policy enforcement live in Ring 0.
2. **Ring 3 User & Service Processes:** Every application, desktop component, filesystem parser, network stack, and device driver runs in unprivileged `CPL=3` with its own isolated `CR3` page table and kernel-owned `CSpace`.
3. **Device / DMA Boundary (Hardware IOMMU):** Memory safety inside the kernel and Rust drivers does **not** protect against malicious or buggy hardware performing Direct Memory Access (DMA). Even formally verified microkernels (such as seL4) must account separately for DMA-capable devices. Therefore, on physical hardware (M13+), PCIe, Thunderbolt, USB, GPU, and network controllers must be confined behind hardware **IOMMU** translation tables so each device can DMA **only** into explicitly granted physical buffers.
4. **User Consent & Compositor Boundary (M8+):** Only the trusted system compositor may draw the top status bar, privacy indicators (camera/mic/screen-share), lock screen, and permission broker prompts—preventing untrusted apps from spoofing consent dialogs or silently capturing another window's pixels/keystrokes.

---

## 2. Threat Classes, Mitigations & Required Adversarial Tests

| Threat Class | Architectural Mitigation | Target Milestone | Required Verification Evidence |
| :--- | :--- | :--- | :--- |
| **User Process Reading/Writing Kernel Memory** | Separate `CR3` PML4 per process; kernel mappings omit `USER_ACCESSIBLE` bit; strict `W^X` | M2 | Adversarial Ring 3 test dereferencing kernel address triggers `#PF` and kills only the attacking process |
| **User Process Executing Privileged Instructions** | Hardware `CPL=3` enforcement (`cli`, `hlt`, `lidt`, `mov cr3`, `in`/`out` rejected) | M2 | Adversarial Ring 3 test executes `cli`/`hlt` → triggers `#GP`, kernel survives and logs termination |
| **Cross-Process Information Leak via Freed RAM** | Kernel zeroes every 4 KiB physical frame before mapping to any user process and on deallocation | M2 | Test writes sentinel pattern in Process A, frees/exits, allocates frame in Process B, asserts all bytes `0x00` |
| **Capability Forgery, Escalation, or Stale Use** | `CSpace` stored exclusively in kernel memory; `mint()` inaccessible via syscalls; monotonic generation tags; attenuation-only `derive()` | M2–M3 | Syscall adversarial suite attempts forgery, `WRITE` escalation from `READ`, and post-revoke IPC → all denied |
| **Driver Crash or Malicious Peripheral Parser** | Drivers and USB/archive parsers run in unprivileged Ring 3 processes supervised by PID 1 | M5–M6 | Fault-injected driver crashes and restarts cleanly while sibling processes continue uninterrupted |
| **Rogue DMA (PCIe / Thunderbolt / Malicious Device)** | Hardware IOMMU per-device DMA domain restricting bus-master writes to granted frames | M13 | IOMMU fault-injection / DMA boundary verification on supported hardware |
| **Unauthorized Network, Camera, Mic, File, or Clipboard Access** | Zero ambient authority; explicit capability tokens minted by Permission Broker + paste-only clipboard handoff | M7–M10 | Untrusted app attempts direct file open, socket connect, mic read, or background clipboard read without grant → denied |
| **Tampered OS Image or Downgrade Attack** | Verified UEFI boot + signed A/B immutable OS slots + rollback protection | M4, M11, M14 | Tampered kernel/package signature rejected before boot or staging |

---

## 3. Explicit Non-Claims

* AegisOS does **not** claim to be safer than Windows, macOS, or Linux until these hardware-enforced boundaries are implemented, adversarially tested, and independently reviewed.
* A microkernel architecture alone does not guarantee OS-wide security; every user-space service (VFS, networking, compositor, broker, package manager) must enforce strict input validation and least privilege.
* Cryptographic primitives will never be custom-invented; vetted libraries and standard algorithms will be used exclusively.
