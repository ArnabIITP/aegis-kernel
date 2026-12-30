# Aegis Kernel — Threat Model & Trust Boundaries

## 1. Trust Boundaries
* **Trusted Computing Base (TCB):** Bootloader handoff (`boot.S`), x86_64 trap/IDT code, and `aegis-core` (memory allocator, capability table, IPC router, scheduler). Kept strictly minimal (<2,000 lines in M1) and written in Rust (`no_std`) with isolated `unsafe` blocks strictly for hardware I/O ports and CPU descriptor tables.
* **Untrusted Domains:** Every `UserTask` and `DriverDomain` holds an isolated capability table (`CSpace`) with **zero ambient authority**. A task cannot address, inspect, or signal any kernel object unless it possesses an unforgeable capability handle with the required rights bits.

## 2. Threats Addressed by Design
| Threat Class | Architectural Mitigation | Verification |
| :--- | :--- | :--- |
| **Privilege Escalation via Handle Manipulation** | Capability derivation enforces strict rights attenuation (`requested_rights ⊆ parent_rights`); any escalation attempt returns `CapError::EscalationDenied`. | Host unit test + live QEMU boot test |
| **Capability Forgery / Stale Handle Reuse** | Every capability slot binds an object ID to a monotonic generation counter; forged or revoked tokens return `CapError::InvalidOrRevoked`. | Host unit test + live QEMU boot test |
| **Memory Information Leaks / Double-Free** | Physical frame allocator zeroes frames on allocation and deallocation and rejects double-free and out-of-range frees. | Host unit test + live QEMU boot test |
| **Driver Crash Causing Total System Panic** | Drivers execute in isolated `DriverDomain` tasks; faulted drivers are transitioned to `Faulted`, cleaned up, and restarted by the Supervisor without halting the kernel or sibling tasks. | Host unit test + live QEMU boot test |
| **Ambient Filesystem / IPC Access** | IPC endpoints require explicit `Rights::SEND` or `Rights::RECV` capabilities per endpoint; unauthorized tasks receive `IpcError::AccessDenied`. | Host unit test + live QEMU boot test |

## 3. Explicit Non-Claims (Current Milestone M1)
* M1 executes kernel self-tests in Ring 0 with software-enforced CSpace isolation; hardware Ring 3 (`CPL=3`) per-process CR3 address-space switching is scheduled for Milestone M2.
* No cryptographic Secure Boot or TPM2 attestation is implemented yet in `aegis-kernel`.
* Not suitable for daily-driver or production security workloads today.
