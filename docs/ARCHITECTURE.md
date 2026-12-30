# AegisOS — Architecture Blueprint v0.2

**Status:** Approved architecture direction (supersedes Blueprint v0.1).  
**Primary Target Architecture:** `x86_64` first, with architecture-specific code isolated under `kernel/src/arch/` so `aarch64` (ARM64) can follow cleanly.  
**Architectural Study References:** Fuchsia Zircon (user-space services, capability handles, IPC-driven OS decomposition) and seL4 (rigorous capability-mediated kernel object access and explicit separation of DMA/IOMMU trust assumptions). AegisOS studies both without copying either wholesale.

---

## 1. Six-Layer Operating System Architecture

A kernel is only the foundation. AegisOS is designed as a complete desktop operating system organized into six strict layers:

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ 6. Aegis Desktop Experience                                                  │
│    Desktop shell · Taskbar · Start menu · Window manager · Control Center ·  │
│    Notifications · Quick Settings · Lock screen · Accessibility              │
├──────────────────────────────────────────────────────────────────────────────┤
│ 5. Native Applications                                                       │
│    Browser · Files · App Store · Settings · Media · Calculator · Editor ·    │
│    Task Manager · Utilities                                                  │
├──────────────────────────────────────────────────────────────────────────────┤
│ 4. Aegis User-Space Services (Isolated, Restartable Ring 3 Processes)        │
│    Filesystems/VFS · Networking · Permission Broker · Audio · Graphics ·     │
│    Device Management · Updates · Package Management · Notifications          │
├──────────────────────────────────────────────────────────────────────────────┤
│ 3. Isolated Driver Processes (Ring 3 Rust Drivers + IOMMU DMA Confinement)   │
│    Storage · USB · Keyboard · Mouse/Trackpad · Wi-Fi · Bluetooth · GPU ·     │
│    Audio · Camera · Printers                                                 │
├──────────────────────────────────────────────────────────────────────────────┤
│ 2. Aegis Microkernel (Ring 0 — Minimal Trusted Computing Base)               │
│    Memory · Address Spaces (CR3/W^X) · Scheduling · Capabilities · IPC ·     │
│    Interrupts · System Calls · IOMMU Policy Hooks                            │
├──────────────────────────────────────────────────────────────────────────────┤
│ 1. Physical Hardware                                                         │
│    CPU · RAM · NVMe · GPU · USB · Network · Audio · Display · Firmware/TPM2  │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Core Engineering Decisions & Reuse Policy

AegisOS owns its architecture, kernel, security boundaries, and system integration—without unnecessarily reinventing fragile low-level protocols:

| Design Area | Adopted Decision |
| :--- | :--- |
| **Library & Protocol Reuse** | Own the OS architecture and integration, but reuse mature, well-audited open-source libraries and protocols where appropriate. **Never invent cryptography.** |
| **Storage & Filesystem** | Start with a simpler, well-tested storage and filesystem implementation in M6 (focusing on crash consistency and recovery). Build a custom CoW filesystem only if concrete requirements later justify it. |
| **Networking (TCP/IP, TLS, QUIC)** | Reuse established memory-safe implementations (e.g., `smoltcp` / vetted Rust TLS stacks) in user space rather than writing raw protocol parsers from scratch. |
| **Web Browser** | Integrate an existing browser engine as a separate major milestone (M12). Evaluate Servo honestly as an evolving Rust engine moving toward production readiness without assuming immediate drop-in everyday compatibility; keep hardened multi-process engine integration open to empirical testing. |
| **Native UI Framework** | Build a consistent native UI toolkit incrementally on top of a tested rendering foundation (2D/GPU scene rendering + HarfBuzz-grade text shaping + semantic accessibility tree from day one). |
| **CPU Architecture Priority** | Focus strictly on `x86_64` through early milestones while isolating architecture-dependent code so `aarch64` can be added later without redesigning core subsystems. |
| **Performance Budgets** | Low boot time (e.g., 2–5 s) and low idle RAM (e.g., 250–500 MB) are **unproven design aspirations**, not release promises. Before making performance claims, establish reproducible benchmarks for cold boot, app launch latency, input-to-photon latency, frame pacing, idle RAM, and battery drain. |
| **Security Claims Policy** | Never claim AegisOS is "safer than Windows or macOS" until measurable security properties pass adversarial test suites and undergo independent security review. |

---

## 3. Complete AegisOS Product Scope (Areas A–H)

| Area | Capabilities |
| :--- | :--- |
| **A. Desktop & User Experience** | Desktop shell, taskbar, Start menu, application launcher, window management (minimize/maximize/close, snapping), virtual workspaces, lock screen, notifications, quick settings, per-monitor layouts, fractional DPI scaling, and light/dark/high-contrast themes. |
| **B. Control Center & System Settings** | Single unified Control Center covering displays, sound, network, Wi-Fi, Bluetooth, printers, USB devices, camera, microphone, privacy & permissions, user accounts, power/battery, storage, updates, recovery, language/IME, and accessibility. |
| **C. Files & Storage** | Tabbed & split-pane file manager, instant search, quick preview, external drives, safe eject, trash/restore, encryption, snapshots/recovery, sandboxed archive extraction, and per-application storage isolation via file-picker capabilities. |
| **D. Applications & Ecosystem** | Signed package format, curated/verified App Store (distinguishing publisher identity from security audit), developer SDK, declarative permissions, atomic updates, clean zero-leftover uninstall, and clearly scoped application compatibility. |
| **E. Browser & Internet** | Modern multi-process browser with profiles, downloads, extensions, bookmarks, strict tab isolation, phishing protection, privacy controls, encrypted DNS, per-app firewall, and VPN support. |
| **F. Security & Privacy** | Hardware-enforced capability permissions, unforgeable system-rendered camera/microphone/screen-share indicators, explicit screen-capture consent, paste-gated clipboard protection, app sandboxing, verified boot, encrypted user data, and atomic A/B rollback recovery. |
| **G. Hardware & Connectivity** | Wi-Fi, Ethernet, Bluetooth, USB (with lockscreen/BadUSB device authorization), GPU acceleration, keyboard, mouse, multi-touch trackpad, audio, webcams, driverless IPP printers/scanners, battery reporting, suspend/resume, and thermal/power management. |
| **H. System Utilities & Accessibility** | Task Manager & resource/permission monitor, terminal, calculator, text editor, media players, screenshot/recording tools; built-in screen reader, magnification, high contrast, full keyboard navigation, captions, multilingual input methods (IME), and first-class Bengali/Indic Unicode shaping & rendering. |

---

## 4. Product-Level Quality Mandates

1. **Security Without Irritating the User:** Permissions must be clear, understandable, scoped (e.g., granting one file via the file picker rather than an entire disk), revocable in one click, and remembered according to the user's choice (`Allow Once`, `While Open`, `Always`, `Deny`).
2. **Fast Without Looking Unfinished:** Responsive menus, smooth frame-paced animations, quick search, lazy-started services, and budgeted background RAM/CPU — validated by automated telemetry rather than guesswork.
3. **Complete and Familiar Desktop:** Everyday tasks (connecting Wi-Fi, installing apps, adding a printer, changing display scaling, managing files, rolling back a failed update) must work cleanly without touching a terminal.
4. **Accessibility From the Beginning:** Screen-reader object trees, keyboard focus navigation, text scaling, high contrast, captions, IMEs, and Bengali/Indic script shaping are architectural requirements of the UI layer from M9 onward, never late add-ons.
5. **Demonstrable Security:** Every security guarantee must map to a documented boundary, explicit failure mode, and automated adversarial test proving an untrusted process cannot bypass it.

---

## 5. Target Workspace Structure (Post-M2 Restructuring)

Once architecture and M2 Ring 3 isolation stabilize, `aegis-kernel` will expand into the full `aegis-os` workspace while preserving full git history:

```text
aegis-os/
├── boot/             # UEFI loader, verified boot metadata, A/B slot layout
├── kernel/           # Ring 0 microkernel (arch/x86_64, mm, sched, cap, ipc, syscall, iommu)
├── crates/           # Shared no_std/std libraries (aegis-abi, aegis-core, aegis-ipc, aegis-ui)
├── drivers/          # Isolated Ring 3 Rust drivers (virtio, nvme, xhci, hid, gpu, audio, net)
├── services/         # Isolated Ring 3 OS daemons (init, vfs, net, compositor, audio, broker, pkg)
├── apps/             # Native desktop shell & applications (shell, settings, files, store, utilities)
├── tests/            # Unit, adversarial process-isolation, fuzzing & QEMU end-to-end suites
└── docs/             # Specifications, threat model, roadmap & hardware compatibility matrix
```
