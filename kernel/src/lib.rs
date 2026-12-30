#![no_std]

pub mod idt;
pub mod mm;
pub mod qemu;
pub mod serial;

use aegis_abi::layout::{
    KERNEL_PHYS_BASE, KERNEL_VIRT_OFFSET, PAGE_SIZE, PHYS_MAP_BASE, StackAllocation,
};
use aegis_core::capability::{CapError, CapHandle, ObjectKind, Rights};
use aegis_core::ipc::{IpcError, IpcRouter};
use aegis_core::memory::{
    MemoryError, PhysFrameAllocator, PhysRange, ReservationPlanner,
};
use aegis_core::multiboot2::{
    parse_multiboot2, validate_header, BootModule, MMAP_TYPE_AVAILABLE, MULTIBOOT2_MAGIC,
};
use aegis_core::paging::{
    audit_master_pml4, build_master_kernel_pml4, lookup_effective, AliasAuditScratch,
    KernelSectionLayout, PTE_ADDR_MASK,
};
use aegis_core::scheduler::{Domain, Scheduler, TaskState};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __data_end: u8;
    static __bss_start: u8;
    static __bss_end: u8;
    static high_boot_stack_bottom: u8;
    static high_boot_stack_top: u8;

    fn switch_stack_and_continue(new_rsp: u64, entry: extern "C" fn() -> !) -> !;
}

static mut PHYS_ALLOC: PhysFrameAllocator = PhysFrameAllocator::new_all_reserved();
static mut AUDIT_SCRATCH: AliasAuditScratch = AliasAuditScratch::new();
static mut MASTER_PML4_PHYS: u64 = 0;
static mut RUNTIME_STACK: StackAllocation = StackAllocation::new(0, 0);
static mut KERNEL_SECTIONS: KernelSectionLayout = KernelSectionLayout {
    boot_phys: PhysRange::empty(),
    text_phys: PhysRange::empty(),
    rodata_phys: PhysRange::empty(),
    data_bss_phys: PhysRange::empty(),
    full_kernel_phys: PhysRange::empty(),
};
static mut PROBE_MODULE: Option<BootModule> = None;
static mut PRE_FAILURES: u32 = 0;
static mut REGRESSION_SCHED: Scheduler = Scheduler::new();
static mut REGRESSION_IPC: IpcRouter = IpcRouter::new();

#[inline]
fn sym_addr(sym: &u8) -> u64 {
    (sym as *const u8) as u64
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[AEGIS-KERNEL] PANIC: {}", info);
    qemu::exit_failure()
}

#[no_mangle]
pub extern "C" fn kmain(multiboot_magic: u64, multiboot_info_phys: u64) -> ! {
    serial::init();

    kprintln!("==================================================================");
    kprintln!(" Aegis Kernel v0.2.0-m2a — Higher-Half Memory & Alias W^X Gate");
    kprintln!(" Zero Linux | Zero Fedora | M2_SPEC v0.2.2 Stage M2-A");
    kprintln!("==================================================================");

    let mut failures: u32 = 0;

    // 1. Verify Multiboot2 magic
    if multiboot_magic == MULTIBOOT2_MAGIC {
        kprintln!(
            "[PASS] Multiboot2 magic verified ({:#x}), info_phys={:#x}",
            multiboot_magic,
            multiboot_info_phys
        );
    } else {
        kprintln!("[FAIL] Unexpected Multiboot2 magic: {:#x}", multiboot_magic);
        failures += 1;
    }

    // 2. Load IDT in higher half before inspecting pre-removal checklist
    idt::init();

    // 3. Collect exact 4 KiB-aligned kernel section layout from linker symbols
    let (
        k_phys_start,
        boot_phys_end,
        text_vstart,
        text_vend,
        rodata_vstart,
        rodata_vend,
        data_vstart,
        bss_vend,
        k_phys_end,
        boot_stk_bot,
        boot_stk_top,
    ) = unsafe {
        let text_vs = sym_addr(&__text_start);
        let bss_ve = sym_addr(&__bss_end);
        (
            KERNEL_PHYS_BASE,
            text_vs - KERNEL_VIRT_OFFSET,
            text_vs,
            sym_addr(&__text_end),
            sym_addr(&__rodata_start),
            sym_addr(&__rodata_end),
            sym_addr(&__data_start),
            bss_ve,
            bss_ve - KERNEL_VIRT_OFFSET,
            sym_addr(&high_boot_stack_bottom),
            sym_addr(&high_boot_stack_top),
        )
    };

    let sections = KernelSectionLayout {
        boot_phys: PhysRange::new(k_phys_start, boot_phys_end),
        text_phys: PhysRange::new(text_vstart - KERNEL_VIRT_OFFSET, text_vend - KERNEL_VIRT_OFFSET),
        rodata_phys: PhysRange::new(
            rodata_vstart - KERNEL_VIRT_OFFSET,
            rodata_vend - KERNEL_VIRT_OFFSET,
        ),
        data_bss_phys: PhysRange::new(
            data_vstart - KERNEL_VIRT_OFFSET,
            bss_vend - KERNEL_VIRT_OFFSET,
        ),
        full_kernel_phys: PhysRange::new(k_phys_start, k_phys_end),
    };

    // 4. Pre-removal checklist (M2_SPEC v0.2.2 Section 3.2)
    let cur_rip = mm::read_rip();
    let cur_rsp = mm::read_rsp();
    let gdtr_base = mm::read_gdtr_base();
    let idtr_base = mm::read_idtr_base();

    let rip_ok = cur_rip >= text_vstart && cur_rip < text_vend;
    let boot_rsp_ok = cur_rsp >= boot_stk_bot && cur_rsp <= boot_stk_top;
    let gdtr_ok = gdtr_base >= rodata_vstart && gdtr_base < rodata_vend;
    let idtr_ok = idtr_base >= data_vstart && idtr_base < bss_vend;

    if rip_ok && boot_rsp_ok && gdtr_ok && idtr_ok {
        kprintln!(
            "[PASS] Pre-removal higher-half check: RIP={:#x} RSP={:#x} GDTR={:#x} IDTR={:#x}",
            cur_rip,
            cur_rsp,
            gdtr_base,
            idtr_base
        );
    } else {
        kprintln!(
            "[FAIL] Pre-removal check failed: rip_ok={} rsp_ok={} gdtr_ok={} idtr_ok={}",
            rip_ok,
            boot_rsp_ok,
            gdtr_ok,
            idtr_ok
        );
        failures += 1;
    }

    // 5. Parse Multiboot2 info strictly via HHDM (temporary 1 GiB HHDM active)
    let mb2_hdr = unsafe { mm::hhdm_slice(multiboot_info_phys, 8) };
    let total_size = match mb2_hdr.and_then(|h| validate_header(h).ok()) {
        Some(sz) => sz,
        None => {
            kprintln!("[FAIL] Invalid Multiboot2 header at phys={:#x}", multiboot_info_phys);
            qemu::exit_failure();
        }
    };
    let mb2_slice = match unsafe { mm::hhdm_slice(multiboot_info_phys, total_size) } {
        Some(s) => s,
        None => {
            kprintln!("[FAIL] Multiboot2 buffer outside HHDM");
            qemu::exit_failure();
        }
    };
    let boot_info = match parse_multiboot2(mb2_slice) {
        Ok(b) => {
            kprintln!(
                "[PASS] Multiboot2 parsed: total_size={}B mmap_entries={} modules={}",
                b.total_size,
                b.mmap_count,
                b.module_count
            );
            b
        }
        Err(e) => {
            kprintln!("[FAIL] Multiboot2 parse error: {:?}", e);
            qemu::exit_failure();
        }
    };

    // 6. Build physical memory reservations (subtract low 1 MiB, kernel, MB2, modules, non-type-1)
    let mut planner = ReservationPlanner::new();
    for entry in boot_info.mmap_entries() {
        if entry.entry_type == MMAP_TYPE_AVAILABLE {
            if let Err(e) = planner.add_available(entry.base, entry.end) {
                kprintln!("[FAIL] Planner add_available error: {:?}", e);
                failures += 1;
            }
        }
    }
    if planner.clamped_above_32tib {
        kprintln!("[WARN] Clamping physical RAM above 32 TiB HHDM window");
    }

    let mut reserve_checked = |start: u64, end: u64, label: &str| {
        if let Err(e) = planner.reserve(start, end) {
            kprintln!("[FAIL] Failed reserving {} [{:#x}..{:#x}): {:?}", label, start, end, e);
            failures += 1;
        }
    };

    reserve_checked(0x0000_0000, 0x0010_0000, "low-1MiB");
    reserve_checked(k_phys_start, k_phys_end, "kernel-image");
    reserve_checked(
        multiboot_info_phys,
        multiboot_info_phys.saturating_add(boot_info.total_size as u64),
        "multiboot2-info",
    );
    for m in boot_info.modules() {
        reserve_checked(m.start, m.end, "boot-module");
    }
    for entry in boot_info.mmap_entries() {
        if entry.entry_type != MMAP_TYPE_AVAILABLE {
            reserve_checked(entry.base, entry.end, "non-available-mmap");
        }
    }

    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(PHYS_ALLOC) };
    alloc.init_from_planner(&planner);

    // Verify reserved areas are genuinely marked reserved in the allocator
    let k_res_ok = alloc.is_reserved(k_phys_start)
        && alloc.is_reserved(0x0)
        && alloc.is_reserved(multiboot_info_phys & !(PAGE_SIZE - 1));
    if k_res_ok && alloc.free_frames() > 512 {
        kprintln!(
            "[PASS] Physical reservations enforced: usable_frames={} ({} KiB free, max_phys={:#x})",
            alloc.total_usable_frames(),
            (alloc.free_frames() as u64) * 4,
            planner.max_phys_end
        );
    } else {
        kprintln!(
            "[FAIL] Allocator reservation check failed (k_res_ok={}, free={})",
            k_res_ok,
            alloc.free_frames()
        );
        failures += 1;
    }

    // Save first boot module (if loaded by GRUB2) to verify HHDM readability AFTER PML4[0] removal
    unsafe {
        if let Some(m) = boot_info.modules().first() {
            PROBE_MODULE = Some(*m);
        }
        KERNEL_SECTIONS = sections;
        PRE_FAILURES = failures;
    }

    // 7. Build final master kernel PML4 (PML4[0..255] == 0, RO+NX HHDM aliases on .boot/.text/.rodata,
    //    4 KiB W^X kernel image, guard-paged runtime stack in KERNEL_STACK_BASE)
    let mut table_access = mm::HhdmTableAccess;
    let prealloc_pdpts = alloc.free_frames() > 1024;
    let (master_pml4, runtime_stack) = match build_master_kernel_pml4(
        &mut table_access,
        alloc,
        &sections,
        planner.max_phys_end,
        prealloc_pdpts,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            kprintln!("[FAIL] build_master_kernel_pml4 failed: {:?}", e);
            qemu::exit_failure();
        }
    };

    unsafe {
        MASTER_PML4_PHYS = master_pml4;
        RUNTIME_STACK = runtime_stack;
    }

    kprintln!(
        "[INFO] Switching CR3 -> final master PML4 ({:#x}) & RSP -> guard-paged stack [{:#x}..{:#x}] (guard={:#x})",
        master_pml4,
        runtime_stack.usable_bottom,
        runtime_stack.top,
        runtime_stack.guard_base
    );

    // 8. Activate final master PML4 (removes low identity mapping PML4[0..255]) & switch RSP
    unsafe {
        mm::write_cr3(master_pml4);
        switch_stack_and_continue(runtime_stack.top, m2a_post_transition_main);
    }
}

extern "C" fn m2a_post_transition_main() -> ! {
    let mut failures = unsafe { PRE_FAILURES };
    let master_pml4 = unsafe { MASTER_PML4_PHYS };
    let runtime_stack = unsafe { RUNTIME_STACK };
    let sections = unsafe { KERNEL_SECTIONS };
    let table_access = mm::HhdmTableAccess;

    // 1. Verify active CR3 matches master PML4 and low identity map PML4[0..255] is removed
    let live_cr3 = mm::read_cr3() & PTE_ADDR_MASK;
    let low_zero = lookup_effective(&table_access, live_cr3, 0x0010_0000).is_none();
    if live_cr3 == master_pml4 && low_zero {
        kprintln!(
            "[PASS] Final master PML4 active (CR3={:#x}); low identity map PML4[0..255] removed",
            live_cr3
        );
    } else {
        kprintln!("[FAIL] CR3/low-half check failed (live={:#x}, expected={:#x}, low_zero={})", live_cr3, master_pml4, low_zero);
        failures += 1;
    }

    // 2. Verify live RSP lies strictly inside the mapped runtime stack allocation (excluding guard page)
    let live_rsp = mm::read_rsp();
    let guard_unmapped = lookup_effective(&table_access, live_cr3, runtime_stack.guard_base).is_none();
    if runtime_stack.contains_rsp(live_rsp) && !runtime_stack.in_guard_page(live_rsp) && guard_unmapped {
        kprintln!(
            "[PASS] Active RSP ({:#x}) verified inside mapped stack [{:#x}..{:#x}] (guard {:#x} unmapped)",
            live_rsp,
            runtime_stack.usable_bottom,
            runtime_stack.top,
            runtime_stack.guard_base
        );
    } else {
        kprintln!("[FAIL] Active stack check failed: RSP={:#x}, guard_unmapped={}", live_rsp, guard_unmapped);
        failures += 1;
    }

    // 3. Verify GRUB2 Multiboot2 boot module is readable via HHDM after PML4[0] removal
    if let Some(m) = unsafe { PROBE_MODULE } {
        let len = (m.end - m.start) as usize;
        let mod_ok = unsafe { mm::hhdm_slice(m.start, len) }
            .map(|bytes| bytes.starts_with(b"AEGIS_M2A_MODULE_PROBE_OK"))
            .unwrap_or(false);
        if mod_ok {
            kprintln!(
                "[PASS] Multiboot2 boot module ({} bytes @ phys {:#x}) readable via HHDM post-unmap",
                len,
                m.start
            );
        } else {
            kprintln!("[FAIL] Multiboot2 boot module probe mismatch at phys {:#x}", m.start);
            failures += 1;
        }
    } else {
        kprintln!("[FAIL] Expected Multiboot2 M2-A probe module not present");
        failures += 1;
    }

    // 4. Live global physical-frame W^X cross-alias audit on active CR3
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_SCRATCH) };
    match audit_master_pml4(&table_access, live_cr3, &sections, &runtime_stack, scratch) {
        Ok(summary) => {
            kprintln!(
                "[PASS] Global cross-alias W^X audit passed: 4K={} 2M={} exec_frames={} writable_frames={} (0 W+X aliases, .rodata RO+NX)",
                summary.audited_4k_pages,
                summary.audited_2m_pages,
                summary.executable_frames,
                summary.writable_frames
            );
        }
        Err(e) => {
            kprintln!("[FAIL] Global cross-alias W^X audit failed: {:?}", e);
            failures += 1;
        }
    }

    // 5. Non-elidable volatile frame scrubbing & deterministic reuse test
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(PHYS_ALLOC) };
    match mm::alloc_zeroed_frame(alloc) {
        Ok(f_a) => {
            let v_a = (PHYS_MAP_BASE + f_a.addr) as *mut u64;
            let mut initially_zero = true;
            for i in 0..512 {
                if unsafe { core::ptr::read_volatile(v_a.add(i)) } != 0 {
                    initially_zero = false;
                }
            }
            // Dirty all 4,096 bytes with 0xA5 pattern
            for i in 0..512 {
                unsafe { core::ptr::write_volatile(v_a.add(i), 0xA5A5_A5A5_A5A5_A5A5u64) };
            }
            let free_ok = mm::free_and_scrub_frame(alloc, f_a.addr).is_ok();
            let double_free_rejected =
                mm::free_and_scrub_frame(alloc, f_a.addr) == Err(MemoryError::DoubleFree);

            let reuse_ok = match mm::alloc_zeroed_frame(alloc) {
                Ok(f_b) => {
                    let same_frame = f_b.addr == f_a.addr;
                    let v_b = (PHYS_MAP_BASE + f_b.addr) as *const u64;
                    let mut all_zero = true;
                    for i in 0..512 {
                        if unsafe { core::ptr::read_volatile(v_b.add(i)) } != 0 {
                            all_zero = false;
                        }
                    }
                    let _ = mm::free_and_scrub_frame(alloc, f_b.addr);
                    same_frame && all_zero
                }
                Err(_) => false,
            };

            if initially_zero && free_ok && double_free_rejected && reuse_ok {
                kprintln!(
                    "[PASS] Volatile frame scrub & deterministic reuse verified (P_A == P_B == {:#x}, 4096B zeroed)",
                    f_a.addr
                );
            } else {
                kprintln!(
                    "[FAIL] Frame scrub test failed (init_zero={} free={} df={} reuse={})",
                    initially_zero,
                    free_ok,
                    double_free_rejected,
                    reuse_ok
                );
                failures += 1;
            }
        }
        Err(e) => {
            kprintln!("[FAIL] alloc_zeroed_frame failed: {:?}", e);
            failures += 1;
        }
    }

    // 6. M1 regression checks running in higher half with PML4[0] unmapped
    idt::trigger_breakpoint();
    idt::trigger_syscall();
    if idt::BREAKPOINT_HITS.load(Ordering::SeqCst) == 1
        && idt::SYSCALL_HITS.load(Ordering::SeqCst) == 1
    {
        kprintln!("[PASS] Higher-half IDT traps (#BP int3 + int 0x80) verified post-transition");
    } else {
        kprintln!("[FAIL] Higher-half IDT traps failed");
        failures += 1;
    }

    let sched = unsafe { &mut *core::ptr::addr_of_mut!(REGRESSION_SCHED) };
    let ipc = unsafe { &mut *core::ptr::addr_of_mut!(REGRESSION_IPC) };
    let sup_tid = sched.spawn("supervisor", Domain::Supervisor).unwrap();
    let drv_tid = sched.spawn("driver-virtio-blk", Domain::DriverDomain).unwrap();
    let vfs_tid = sched.spawn("service-vfs", Domain::UserTask).unwrap();
    let app_tid = sched.spawn("untrusted-app", Domain::UserTask).unwrap();
    let vfs_ep = ipc.create_endpoint().unwrap();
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

    let m1_ipc_ok = ipc
        .send(&sched.get(app_tid).unwrap().cspace, app_send, app_tid, b"m2a-ok")
        .is_ok()
        && ipc
            .recv(&sched.get(vfs_tid).unwrap().cspace, vfs_recv)
            .map(|m| m.as_bytes() == b"m2a-ok")
            .unwrap_or(false)
        && sched
            .get_mut(app_tid)
            .unwrap()
            .cspace
            .derive(app_send, Rights::SEND.union(Rights::WRITE))
            == Err(CapError::EscalationDenied)
        && ipc.send(
            &sched.get(app_tid).unwrap().cspace,
            CapHandle {
                slot: app_send.slot,
                generation: app_send.generation + 77,
            },
            app_tid,
            b"bad",
        ) == Err(IpcError::AccessDenied(CapError::InvalidOrRevoked));

    let _ = sched.schedule_next();
    let _ = sched.schedule_next();
    let _ = sched.fault_task(drv_tid);
    let m1_sched_ok = sched.schedule_next() == Some(vfs_tid)
        && sched.restart_faulted_task(drv_tid) == Ok(1)
        && sched.get(drv_tid).unwrap().state == TaskState::Ready
        && sched.get(sup_tid).is_some();

    if m1_ipc_ok && m1_sched_ok {
        kprintln!("[PASS] M1 core data-structure regression checks passed under final PML4");
    } else {
        kprintln!("[FAIL] M1 regression checks failed (ipc={} sched={})", m1_ipc_ok, m1_sched_ok);
        failures += 1;
    }

    kprintln!("==================================================================");
    if failures == 0 {
        kprintln!("=== AEGIS_KERNEL_M2A_PASS ===");
        kprintln!("=== AEGIS_KERNEL_QEMU_BOOT_PASS ===");
        kprintln!("==================================================================");
        qemu::exit_success()
    } else {
        kprintln!("=== AEGIS_KERNEL_M2A_FAIL (failures={}) ===", failures);
        kprintln!("==================================================================");
        qemu::exit_failure()
    }
}
