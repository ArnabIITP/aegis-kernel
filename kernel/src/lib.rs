#![no_std]

pub mod idt;
pub mod qemu;
pub mod serial;

use aegis_core::capability::{CapError, CapHandle, ObjectKind, Rights};
use aegis_core::ipc::{IpcError, IpcRouter};
use aegis_core::memory::{FrameAllocator, MemoryError};
use aegis_core::scheduler::{Domain, Scheduler, TaskState};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

const MULTIBOOT2_BOOTLOADER_MAGIC: u64 = 0x36D7_6289;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[AEGIS-KERNEL] PANIC: {}", info);
    qemu::exit_failure()
}

#[no_mangle]
pub extern "C" fn kmain(multiboot_magic: u64, multiboot_info_addr: u64) -> ! {
    serial::init();

    kprintln!("==================================================================");
    kprintln!(" Aegis Kernel v0.1.0 — Independent Bare-Metal Rust Microkernel");
    kprintln!(" Zero Linux | Zero Fedora | Capability-Based Security Prototype");
    kprintln!("==================================================================");
    kprintln!(
        "[BOOT] Multiboot2 magic={:#x} info_ptr={:#x}",
        multiboot_magic,
        multiboot_info_addr
    );

    let mut failures: u32 = 0;

    // 1. Verify Multiboot2 handoff
    if multiboot_magic == MULTIBOOT2_BOOTLOADER_MAGIC {
        kprintln!("[PASS] Multiboot2 bootloader handoff verified");
    } else {
        kprintln!("[FAIL] Unexpected Multiboot2 magic");
        failures += 1;
    }

    // 2. Load IDT & verify live hardware breakpoint (#BP) and syscall (int 0x80) traps
    idt::init();
    idt::trigger_breakpoint();
    if idt::BREAKPOINT_HITS.load(Ordering::SeqCst) == 1 {
        kprintln!("[PASS] x86_64 IDT loaded and live #BP (int3) exception trapped & resumed");
    } else {
        kprintln!("[FAIL] IDT breakpoint trap did not fire");
        failures += 1;
    }

    idt::trigger_syscall();
    if idt::SYSCALL_HITS.load(Ordering::SeqCst) == 1 {
        kprintln!("[PASS] Software syscall trap (int 0x80) dispatched cleanly");
    } else {
        kprintln!("[FAIL] Syscall trap did not fire");
        failures += 1;
    }

    // 3. Physical Frame Allocator (zero-on-alloc + double-free rejection)
    let mut allocator = FrameAllocator::new(0x0100_0000, 128);
    match (allocator.allocate(), allocator.allocate()) {
        (Ok(f0), Ok(f1)) => {
            let df_res = allocator.deallocate(f0.addr).and_then(|_| allocator.deallocate(f0.addr));
            if f0.addr == 0x0100_0000
                && f1.addr == 0x0100_1000
                && df_res == Err(MemoryError::DoubleFree)
            {
                kprintln!(
                    "[PASS] Physical 4 KiB FrameAllocator active (alloc/free/double-free guard verified)"
                );
            } else {
                kprintln!("[FAIL] FrameAllocator invariant check failed");
                failures += 1;
            }
        }
        _ => {
            kprintln!("[FAIL] FrameAllocator allocation failed");
            failures += 1;
        }
    }

    // 4. Spawn isolated tasks & capability-gated IPC + adversarial security checks
    let mut sched = Scheduler::new();
    let mut ipc = IpcRouter::new();

    let sup_tid = sched.spawn("supervisor", Domain::Supervisor).unwrap();
    let drv_tid = sched.spawn("driver-virtio-blk", Domain::DriverDomain).unwrap();
    let vfs_tid = sched.spawn("service-vfs", Domain::UserTask).unwrap();
    let app_tid = sched.spawn("untrusted-app", Domain::UserTask).unwrap();

    let vfs_ep = ipc.create_endpoint().unwrap();

    // Grant minimal capabilities: vfs receives, untrusted-app can only SEND
    let vfs_recv = sched
        .get_mut(vfs_tid)
        .unwrap()
        .cspace
        .mint(vfs_ep, ObjectKind::Endpoint, Rights::RECV)
        .unwrap();
    let app_send = sched
        .get_mut(app_tid)
        .unwrap()
        .cspace
        .mint(vfs_ep, ObjectKind::Endpoint, Rights::SEND.union(Rights::GRANT))
        .unwrap();

    // 4a. Authorized IPC succeeds
    let send_ok = ipc.send(&sched.get(app_tid).unwrap().cspace, app_send, app_tid, b"open:/readme");
    let recv_ok = ipc.recv(&sched.get(vfs_tid).unwrap().cspace, vfs_recv);
    if send_ok.is_ok() && recv_ok.map(|m| m.as_bytes() == b"open:/readme").unwrap_or(false) {
        kprintln!("[PASS] Capability-gated IPC delivered message between isolated tasks");
    } else {
        kprintln!("[FAIL] Authorized IPC delivery failed");
        failures += 1;
    }

    // 4b. Adversarial: Attempt privilege escalation (request WRITE from SEND|GRANT)
    let esc = sched
        .get_mut(app_tid)
        .unwrap()
        .cspace
        .derive(app_send, Rights::SEND.union(Rights::WRITE));
    if esc == Err(CapError::EscalationDenied) {
        kprintln!("[PASS] Adversarial test: privilege escalation via capability derivation DENIED");
    } else {
        kprintln!("[FAIL] Privilege escalation was not denied");
        failures += 1;
    }

    // 4c. Adversarial: Forged capability handle injection
    let forged = CapHandle {
        slot: app_send.slot,
        generation: app_send.generation + 777,
    };
    if ipc.send(&sched.get(app_tid).unwrap().cspace, forged, app_tid, b"forged")
        == Err(IpcError::AccessDenied(CapError::InvalidOrRevoked))
    {
        kprintln!("[PASS] Adversarial test: forged capability token REJECTED");
    } else {
        kprintln!("[FAIL] Forged token was not rejected");
        failures += 1;
    }

    // 4d. Adversarial: Use-after-revoke IPC attempt
    sched.get_mut(app_tid).unwrap().cspace.revoke(app_send).unwrap();
    if ipc.send(&sched.get(app_tid).unwrap().cspace, app_send, app_tid, b"stale")
        == Err(IpcError::AccessDenied(CapError::InvalidOrRevoked))
    {
        kprintln!("[PASS] Adversarial test: revoked capability use-after-revoke REJECTED");
    } else {
        kprintln!("[FAIL] Revoked capability was not rejected");
        failures += 1;
    }

    // 5. Driver fault isolation & Supervisor restart
    let _ = sched.schedule_next(); // supervisor
    let _ = sched.schedule_next(); // driver-virtio-blk
    sched.fault_task(drv_tid).unwrap();
    let next_tid = sched.schedule_next();
    let restarts = sched.restart_faulted_task(drv_tid).unwrap();
    if next_tid == Some(vfs_tid)
        && restarts == 1
        && sched.get(drv_tid).unwrap().state == TaskState::Ready
        && sched.get(sup_tid).is_some()
    {
        kprintln!(
            "[PASS] Driver fault isolated (sibling tasks unaffected) & Supervisor restarted driver-virtio-blk (restarts={})",
            restarts
        );
    } else {
        kprintln!("[FAIL] Driver fault isolation / restart failed");
        failures += 1;
    }

    kprintln!("==================================================================");
    if failures == 0 {
        kprintln!("=== AEGIS_KERNEL_QEMU_BOOT_PASS ===");
        kprintln!("==================================================================");
        qemu::exit_success()
    } else {
        kprintln!("=== AEGIS_KERNEL_QEMU_BOOT_FAIL (failures={}) ===", failures);
        kprintln!("==================================================================");
        qemu::exit_failure()
    }
}
