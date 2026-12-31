#![no_std]

pub mod cpu;
pub mod gdt;
pub mod idt;
pub mod loader;
pub mod mm;
pub mod qemu;
pub mod serial;
pub mod usercopy;
pub mod usermode;

use aegis_abi::layout::{
    KERNEL_PHYS_BASE, KERNEL_VIRT_OFFSET, PAGE_SIZE, PHYS_MAP_BASE, USER_MIN_ADDR,
    USER_RESERVED_GAP_START, USER_RESERVED_GAP_END, USER_STACK_BOTTOM, USER_STACK_GUARD_BASE,
    USER_STACK_TOP, StackAllocation,
};
use aegis_core::arch_desc::{SEL_KERNEL_CODE, SEL_KERNEL_DATA, SEL_TSS, SEL_USER_CODE, SEL_USER_DATA};
use aegis_core::capability::{CapError, CapHandle, ObjectKind, Rights};
use aegis_core::elf64::ElfError;
use aegis_core::loader::ElfLoadError;
use aegis_core::ipc::{IpcError, IpcRouter};
use aegis_core::memory::{
    MemoryError, PhysFrame, PhysFrameAllocator, PhysRange, ReservationPlanner,
};
use aegis_core::multiboot2::{
    parse_multiboot2, validate_header, BootModule, MMAP_TYPE_AVAILABLE, MULTIBOOT2_MAGIC,
};
use aegis_core::paging::{
    allocate_kernel_stack_slot, audit_kernel_stack, audit_master_pml4, build_master_kernel_pml4,
    lookup_effective, pml4_index, pdpt_index, pd_index, AliasAuditScratch, KernelSectionLayout,
    PTE_ADDR_MASK, PTE_HUGE, PTE_PRESENT, PTE_USER, PTE_WRITABLE, PTE_NX,
    PhysTableAccess,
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
static mut USER_MODULE: Option<BootModule> = None;
static mut PRE_FAILURES: u32 = 0;
static mut REGRESSION_SCHED: Scheduler = Scheduler::new();
static mut REGRESSION_IPC: IpcRouter = IpcRouter::new();
static mut M2C_SKIPPED_FRAME_ADDRS: [u64; 512] = [0; 512];
static mut M2C_COPY_BUFFER: [u8; 4096] = [0; 4096];
static M2C_COPY_PATTERN: [u8; 4096] = [0xA5; 4096];
static M2C_LONG_COPY_PATTERN: [u8; 4097] = [0x5A; 4097];

#[inline]
fn sym_addr(sym: &u8) -> u64 {
    (sym as *const u8) as u64
}


/// Select a test-owned physical frame whose HHDM alias is still a 2 MiB PDE.
/// Any lower free frames are temporarily held so the deterministic allocator can advance,
/// then returned after the target is claimed. This makes the live test prove an actual huge
/// page split even when the linked kernel consumes part of the first 2 MiB physical region.
fn allocate_frame_with_2m_hhdm_alias(
    alloc: &mut PhysFrameAllocator,
    master_pml4: u64,
) -> Result<PhysFrame, MemoryError> {
    let mut skipped = 0usize;
    let access = mm::HhdmTableAccess;
    loop {
        let frame = match alloc.allocate_user_frame() {
            Ok(frame) => frame,
            Err(error) => {
                unsafe {
                    for i in 0..skipped {
                        let _ = alloc.deallocate(M2C_SKIPPED_FRAME_ADDRS[i]);
                    }
                }
                return Err(error);
            }
        };
        let hhdm = PHYS_MAP_BASE + frame.addr;
        let e4 = access.table_entries(master_pml4)[pml4_index(hhdm)];
        let e3 = access.table_entries(e4 & PTE_ADDR_MASK)[pdpt_index(hhdm)];
        let e2 = if (e3 & PTE_HUGE) == 0 {
            access.table_entries(e3 & PTE_ADDR_MASK)[pd_index(hhdm)]
        } else {
            e3
        };
        if frame.addr >= 0x0020_0000 && (e2 & (PTE_PRESENT | PTE_HUGE)) == (PTE_PRESENT | PTE_HUGE) {
            unsafe {
                for i in 0..skipped {
                    alloc.deallocate(M2C_SKIPPED_FRAME_ADDRS[i])?;
                }
            }
            if !mm::scrub_phys_frame(frame.addr) {
                alloc.deallocate(frame.addr)?;
                return Err(MemoryError::OutOfRange);
            }
            return Ok(frame);
        }
        if skipped >= 512 {
            alloc.deallocate(frame.addr)?;
            unsafe {
                for i in 0..skipped {
                    let _ = alloc.deallocate(M2C_SKIPPED_FRAME_ADDRS[i]);
                }
            }
            return Err(MemoryError::OutOfMemory);
        }
        unsafe {
            M2C_SKIPPED_FRAME_ADDRS[skipped] = frame.addr;
        }
        skipped += 1;
    }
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
    kprintln!(" Aegis Kernel v0.2.2-m2d — ELF64 Loader & Genuine Ring 3 Gate");
    kprintln!(" Zero Linux | Zero Fedora | M2_SPEC v0.2.2 Stage M2-A..M2-D");
    kprintln!("==================================================================");

    let mut failures: u32 = 0;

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

    idt::init_early();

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

    let probe_module = match boot_info.find_unique_module(b"aegis-m2a-probe") {
        Ok(module) => module,
        Err(error) => {
            kprintln!("[FAIL] Unique M2-A probe module lookup failed: {:?}", error);
            qemu::exit_failure();
        }
    };
    let user_module = match boot_info.find_unique_module(b"aegis-user-m2d") {
        Ok(module) => module,
        Err(error) => {
            kprintln!("[FAIL] Unique M2-D user ELF module lookup failed: {:?}", error);
            qemu::exit_failure();
        }
    };
    kprintln!(
        "[PASS] Multiboot2 exact module lookup: M2-A={} bytes, M2-D user ELF={} bytes",
        probe_module.end - probe_module.start,
        user_module.end - user_module.start
    );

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

    unsafe {
        PROBE_MODULE = Some(probe_module);
        USER_MODULE = Some(user_module);
        KERNEL_SECTIONS = sections;
        PRE_FAILURES = failures;
    }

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
        "[INFO] Switching CR3 -> final master PML4 ({:#x}) & RSP -> Slot 0 boot stack [{:#x}..{:#x}] (guard={:#x})",
        master_pml4,
        runtime_stack.usable_bottom,
        runtime_stack.top,
        runtime_stack.guard_base
    );

    unsafe {
        mm::write_cr3(master_pml4);
        switch_stack_and_continue(runtime_stack.top, m2_post_transition_main);
    }
}

extern "C" fn m2_post_transition_main() -> ! {
    let mut m2a_failures = unsafe { PRE_FAILURES };
    let mut m2b_failures: u32 = 0;

    let master_pml4 = unsafe { MASTER_PML4_PHYS };
    let runtime_stack = unsafe { RUNTIME_STACK };
    let sections = unsafe { KERNEL_SECTIONS };
    let mut table_access = mm::HhdmTableAccess;
    let alloc = unsafe { &mut *core::ptr::addr_of_mut!(PHYS_ALLOC) };

    // === M2-A Regression Gates ===
    let live_cr3 = mm::read_cr3() & PTE_ADDR_MASK;
    let low_zero = lookup_effective(&table_access, live_cr3, 0x0010_0000).is_none();
    if live_cr3 == master_pml4 && low_zero {
        kprintln!(
            "[PASS] Final master PML4 active (CR3={:#x}); low identity map PML4[0..255] removed",
            live_cr3
        );
    } else {
        kprintln!("[FAIL] CR3/low-half check failed");
        m2a_failures += 1;
    }

    let live_rsp = mm::read_rsp();
    let guard_unmapped = lookup_effective(&table_access, live_cr3, runtime_stack.guard_base).is_none();
    if runtime_stack.contains_rsp(live_rsp) && !runtime_stack.in_guard_page(live_rsp) && guard_unmapped {
        kprintln!(
            "[PASS] Active RSP ({:#x}) verified inside Slot 0 stack [{:#x}..{:#x}] (guard {:#x} unmapped)",
            live_rsp,
            runtime_stack.usable_bottom,
            runtime_stack.top,
            runtime_stack.guard_base
        );
    } else {
        kprintln!("[FAIL] Active stack check failed: RSP={:#x}", live_rsp);
        m2a_failures += 1;
    }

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
            kprintln!("[FAIL] Multiboot2 boot module probe mismatch");
            m2a_failures += 1;
        }
    } else {
        kprintln!("[FAIL] Multiboot2 probe module missing");
        m2a_failures += 1;
    }

    // === M2-B Step 1: Allocate IST1..IST5 (Slots 1..5) and RSP0 (Slot 6), preserving Slot 0 ===
    let ist_df = allocate_kernel_stack_slot(&mut table_access, alloc, live_cr3, 1);
    let ist_nmi = allocate_kernel_stack_slot(&mut table_access, alloc, live_cr3, 2);
    let ist_mc = allocate_kernel_stack_slot(&mut table_access, alloc, live_cr3, 3);
    let ist_db = allocate_kernel_stack_slot(&mut table_access, alloc, live_cr3, 4);
    let ist_gp = allocate_kernel_stack_slot(&mut table_access, alloc, live_cr3, 5);
    let rsp0_stk = allocate_kernel_stack_slot(&mut table_access, alloc, live_cr3, 6);

    let priv_stacks = match (ist_df, ist_nmi, ist_mc, ist_db, ist_gp, rsp0_stk) {
        (Ok(s1), Ok(s2), Ok(s3), Ok(s4), Ok(s5), Ok(s6)) => gdt::PrivilegeStacks {
            boot_slot0: runtime_stack,
            ist_df: s1,
            ist_nmi: s2,
            ist_mc: s3,
            ist_db: s4,
            ist_gp: s5,
            rsp0: s6,
        },
        _ => {
            kprintln!("[FAIL] M2B-01: Failed allocating IST1..IST5 / RSP0 guard-paged stacks");
            qemu::exit_failure();
        }
    };

    let mut all_7_guards_ok = true;
    for stk in priv_stacks.as_array() {
        if audit_kernel_stack(&table_access, live_cr3, &stk).is_err() {
            all_7_guards_ok = false;
        }
    }

    // === M2-B Step 2: Runtime GDT + 64-bit TSS (ltr 0x28) + IA32_GS_BASE ===
    let (gdt_addr, per_cpu_addr) = gdt::init(&priv_stacks);

    // === M2-B Step 3: CPUID leaf-7 check + SMEP/SMAP activation (FSGSBASE=0) ===
    let feats = cpu::init_security_features();

    // === M2-B Step 4: Install normalized 32-vector IDT with IST1..IST5 ===
    idt::install_m2b_ist_idt(priv_stacks);

    let tr_live = cpu::read_tr();
    let gdtr_live = mm::read_gdtr_base();
    let gs_live = cpu::read_gs_base();

    let m2b01_ok = all_7_guards_ok
        && tr_live == SEL_TSS
        && gdtr_live == gdt_addr
        && gs_live == per_cpu_addr
        && feats.smep_enabled
        && feats.smap_enabled
        && !feats.fsgsbase_enabled;

    if m2b01_ok {
        kprintln!(
            "[PASS] M2B-01: CPUID(max={:#x}) SMEP=on SMAP=on FSGSBASE=off TR={:#x} GDTR={:#x} GS_BASE={:#x} (7/7 stack guards unmapped)",
            feats.max_basic_leaf,
            tr_live,
            gdtr_live,
            gs_live
        );
    } else {
        kprintln!(
            "[FAIL] M2B-01: guards={} TR={:#x} GDTR={:#x} GS={:#x} feats={:?}",
            all_7_guards_ok,
            tr_live,
            gdtr_live,
            gs_live,
            feats
        );
        m2b_failures += 1;
    }

    // === M2-B Proof M2B-02: Normalized #BP (int3) ===
    idt::trigger_breakpoint();
    if idt::BREAKPOINT_HITS.load(Ordering::SeqCst) == 1 && idt::BREAKPOINT_OK.load(Ordering::SeqCst)
    {
        kprintln!("[PASS] M2B-02: Normalized #BP (int3) verified (vec=3 err=0 did_swapgs=0 16B-aligned)");
    } else {
        kprintln!("[FAIL] M2B-02: Normalized #BP check failed");
        m2b_failures += 1;
    }

    // === M2-B Proof M2B-03: IST4 Switch + Paranoid GS_BASE via Hardware RFLAGS.TF Single-Step #DB ===
    idt::run_m2b_db_tf_normal_probe();
    let tf_clear_after_normal = (cpu::read_rflags() & cpu::RFLAGS_TF) == 0;
    let post_iretq_gs = idt::run_m2b_db_tf_paranoid_probe();
    let tf_clear_after_paranoid = (cpu::read_rflags() & cpu::RFLAGS_TF) == 0;
    let gs_restored_to_kernel = cpu::read_gs_base() == per_cpu_addr;
    if idt::DB_NORMAL_OK.load(Ordering::SeqCst)
        && idt::DB_PARANOID_OK.load(Ordering::SeqCst)
        && tf_clear_after_normal
        && tf_clear_after_paranoid
        && post_iretq_gs == 0
        && gs_restored_to_kernel
    {
        kprintln!(
            "[PASS] M2B-03: IST4 hardware RFLAGS.TF single-step #DB verified normal (did_swapgs=0) & paranoid Ring 0 user-GS window (did_swapgs=1, saved TF cleared, post-iretq GS=0, kernel GS restored)"
        );
    } else {
        kprintln!(
            "[FAIL] M2B-03: db_norm={} db_par={} tf_norm={} tf_par={} post_iretq_gs={:#x} kern_gs_ok={}",
            idt::DB_NORMAL_OK.load(Ordering::SeqCst),
            idt::DB_PARANOID_OK.load(Ordering::SeqCst),
            tf_clear_after_normal,
            tf_clear_after_paranoid,
            post_iretq_gs,
            gs_restored_to_kernel
        );
        m2b_failures += 1;
    }

    // === M2-B Proof M2B-04: Hardware #GP on IST5 ===
    let gp_recovered = unsafe { idt::aegis_m2b_probe_gp() };
    if gp_recovered == 1 && idt::GP_PROBE_OK.load(Ordering::SeqCst) {
        kprintln!("[PASS] M2B-04: Hardware #GP (non-canonical read) trapped on IST5, verified & recovered cleanly");
    } else {
        kprintln!(
            "[FAIL] M2B-04: gp_recovered={} flag={}",
            gp_recovered,
            idt::GP_PROBE_OK.load(Ordering::SeqCst)
        );
        m2b_failures += 1;
    }

    // === M2-B Proof M2B-05: Hardware #PF While AC==1 + Saved RFLAGS.AC Clear ===
    let pf_ac_recovered = unsafe { idt::aegis_m2b_probe_pf_ac() };
    let live_ac_after = (cpu::read_rflags() & cpu::RFLAGS_AC) == 0;
    if pf_ac_recovered == 1 && idt::PF_AC_PROBE_OK.load(Ordering::SeqCst) && live_ac_after {
        kprintln!(
            "[PASS] M2B-05: Hardware #PF under AC=1 verified stub CLAC (live AC=0 on entry), CR2=0x1000, and saved frame.rflags.AC cleared prior to iretq"
        );
    } else {
        kprintln!(
            "[FAIL] M2B-05: recovered={} flag={} live_ac_after={}",
            pf_ac_recovered,
            idt::PF_AC_PROBE_OK.load(Ordering::SeqCst),
            live_ac_after
        );
        m2b_failures += 1;
    }

    // === M2-A & M2B-06: Global Cross-Alias W^X Audit (Now Including All 7 Stacks) ===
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
            m2a_failures += 1;
        }
    }

    // === M2-A Volatile Frame Scrub & Deterministic Reuse ===
    match mm::alloc_zeroed_user_frame(alloc) {
        Ok(f_a) => {
            let v_a = (PHYS_MAP_BASE + f_a.addr) as *mut u64;
            let mut initially_zero = true;
            for i in 0..512 {
                if unsafe { core::ptr::read_volatile(v_a.add(i)) } != 0 {
                    initially_zero = false;
                }
            }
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
                kprintln!("[FAIL] Frame scrub test failed");
                m2a_failures += 1;
            }
        }
        Err(e) => {
            kprintln!("[FAIL] alloc_zeroed_frame failed: {:?}", e);
            m2a_failures += 1;
        }
    }

    // === M1 Core Data-Structure Regression ===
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
        .send(&sched.get(app_tid).unwrap().cspace, app_send, app_tid, b"m2b-ok")
        .is_ok()
        && ipc
            .recv(&sched.get(vfs_tid).unwrap().cspace, vfs_recv)
            .map(|m| m.as_bytes() == b"m2b-ok")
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
        kprintln!("[PASS] M2B-06: M2-A & M1 regression checks passed under final PML4 + IST IDT");
    } else {
        kprintln!("[FAIL] M2B-06: M1 regression checks failed");
        m2b_failures += 1;
    }

    let m2c_failures = run_m2c_gates(
        alloc,
        live_cr3,
        &sections,
        &runtime_stack,
        &priv_stacks,
        &mut table_access,
        m1_ipc_ok && m1_sched_ok,
        m2a_failures == 0,
        m2b_failures == 0,
    );

    let user_module = match unsafe { USER_MODULE } {
        Some(module) => module,
        None => {
            kprintln!("[FAIL] M2D-03: named user module was not retained from Multiboot2");
            qemu::exit_failure();
        }
    };
    let m2d03_failures = run_m2d03_gates(
        alloc,
        live_cr3,
        &sections,
        user_module,
    );

    let (m2d04_failures, m2d05_failures) = run_m2d04_05_gates(
        alloc,
        live_cr3,
        &sections,
        &runtime_stack,
        &priv_stacks,
        per_cpu_addr,
        user_module,
    );

    let m2d06_failures = run_m2d06_regression(
        &table_access,
        live_cr3,
        &sections,
        &runtime_stack,
        &priv_stacks,
        per_cpu_addr,
        m2a_failures == 0 && m2b_failures == 0 && m2c_failures == 0,
        m2d03_failures == 0 && m2d04_failures == 0 && m2d05_failures == 0,
    );

    kprintln!("==================================================================");
    if m2a_failures == 0 {
        kprintln!("=== AEGIS_KERNEL_M2A_PASS ===");
    }
    if m2b_failures == 0 {
        kprintln!("=== AEGIS_KERNEL_M2B_PASS ===");
    }
    if m2c_failures == 0 {
        kprintln!("=== AEGIS_KERNEL_M2C_PASS ===");
    }
    if m2a_failures == 0
        && m2b_failures == 0
        && m2c_failures == 0
        && m2d03_failures == 0
        && m2d04_failures == 0
        && m2d05_failures == 0
        && m2d06_failures == 0
    {
        kprintln!("=== AEGIS_KERNEL_M2D_PASS ===");
        kprintln!("=== AEGIS_KERNEL_QEMU_BOOT_PASS ===");
        kprintln!("==================================================================");
        qemu::exit_success()
    } else {
        kprintln!(
            "=== AEGIS_KERNEL_M2D_FAIL (m2a={}, m2b={}, m2c={}, m2d03={}, m2d04={}, m2d05={}, m2d06={}) ===",
            m2a_failures,
            m2b_failures,
            m2c_failures,
            m2d03_failures,
            m2d04_failures,
            m2d05_failures,
            m2d06_failures
        );
        kprintln!("==================================================================");
        qemu::exit_failure()
    }
}


/// Live M2-C acceptance gates. This deliberately remains a Ring 0 harness:
/// no ELF loading, CPL3 entry, syscall MSRs, or syscall dispatch are performed.
fn run_m2c_gates(
    alloc: &mut PhysFrameAllocator,
    master_pml4: u64,
    sections: &KernelSectionLayout,
    runtime_stack: &StackAllocation,
    priv_stacks: &gdt::PrivilegeStacks,
    table_access: &mut mm::HhdmTableAccess,
    m1_regression_ok: bool,
    m2a_previous_ok: bool,
    m2b_previous_ok: bool,
) -> u32 {
    let mut failures = 0u32;

    let mut space1 = match mm::UserAddressSpace::create(alloc, master_pml4) {
        Ok(space) => space,
        Err(error) => {
            kprintln!("[FAIL] M2C-01: create_user_pml4 failed: {:?}", error);
            qemu::exit_failure();
        }
    };
    let user_root = space1.root_phys();
    let low_half_zero = (0..256).all(|index| table_access.table_entries(user_root)[index] == 0);
    let upper_half_exact = (256..512).all(|index| {
        table_access.table_entries(user_root)[index]
            == table_access.table_entries(master_pml4)[index]
    });
    unsafe { space1.activate(); }
    let active_cr3_ok = (mm::read_cr3() & PTE_ADDR_MASK) == user_root;
    if low_half_zero && upper_half_exact && active_cr3_ok {
        kprintln!(
            "[PASS] M2C-01: user PML4 created, low half zero, PML4[256..511] cloned exactly, user CR3 active"
        );
    } else {
        kprintln!(
            "[FAIL] M2C-01: low_zero={} upper_clone={} active_cr3={}",
            low_half_zero,
            upper_half_exact,
            active_cr3_ok
        );
        failures += 1;
    }

    // Force the RX test frame to come from a physical range currently represented by a 2 MiB
    // HHDM PDE, not from the kernel-overlapping first 2 MiB region's 4 KiB mappings.
    let code_frame = match allocate_frame_with_2m_hhdm_alias(alloc, master_pml4) {
        Ok(frame) => frame,
        Err(error) => {
            kprintln!("[FAIL] M2C-02: no allocatable 2 MiB HHDM leaf frame: {:?}", error);
            qemu::exit_failure();
        }
    };
    let ro_frame = match mm::alloc_zeroed_user_frame(alloc) {
        Ok(frame) => frame,
        Err(error) => {
            kprintln!("[FAIL] M2-C rodata-frame allocation failed: {:?}", error);
            qemu::exit_failure();
        }
    };
    let rw_frame = match mm::alloc_zeroed_user_frame(alloc) {
        Ok(frame) => frame,
        Err(error) => {
            kprintln!("[FAIL] M2-C data-frame allocation failed: {:?}", error);
            qemu::exit_failure();
        }
    };

    let code_va = USER_MIN_ADDR;
    let ro_va = USER_MIN_ADDR + 2 * PAGE_SIZE;
    let rw_va = USER_MIN_ADDR + 3 * PAGE_SIZE;
    let map_code = space1.map_page(alloc, code_va, code_frame.addr, PTE_USER);
    let map_ro = space1.map_page(alloc, ro_va, ro_frame.addr, PTE_USER | PTE_NX);
    let map_rw = space1.map_page(
        alloc,
        rw_va,
        rw_frame.addr,
        PTE_USER | PTE_WRITABLE | PTE_NX,
    );
    if map_code.is_err() || map_ro.is_err() || map_rw.is_err() {
        kprintln!(
            "[FAIL] M2C-02: map code={:?} rodata={:?} data={:?}",
            map_code,
            map_ro,
            map_rw
        );
        qemu::exit_failure();
    }

    let hhdm_code_va = PHYS_MAP_BASE + code_frame.addr;
    let h4 = table_access.table_entries(master_pml4)[pml4_index(hhdm_code_va)];
    let h3 = table_access.table_entries(h4 & PTE_ADDR_MASK)[pdpt_index(hhdm_code_va)];
    let h2 = if (h3 & PTE_HUGE) != 0 {
        h3
    } else {
        table_access.table_entries(h3 & PTE_ADDR_MASK)[pd_index(hhdm_code_va)]
    };
    let huge_leaf_was_split = (h2 & PTE_PRESENT) != 0 && (h2 & PTE_HUGE) == 0;
    let user_code = lookup_effective(table_access, user_root, code_va);
    let hhdm_code = lookup_effective(table_access, master_pml4, hhdm_code_va);
    let hhdm_neighbor = lookup_effective(
        table_access,
        master_pml4,
        hhdm_code_va + PAGE_SIZE,
    );
    let code_permissions_ok = matches!(user_code, Some((p, false, true, true)) if p == code_frame.addr)
        && matches!(hhdm_code, Some((p, false, false, false)) if p == code_frame.addr)
        && matches!(hhdm_neighbor, Some((p, true, false, false)) if p == code_frame.addr + PAGE_SIZE);
    let user_audit_ok = {
        let audit_scratch = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_SCRATCH) };
        space1.audit(sections, audit_scratch).is_ok()
    };
    if huge_leaf_was_split && code_permissions_ok && user_audit_ok {
        kprintln!(
            "[PASS] M2C-02: USER RX / RO+NX / RW+NX mappings; 2 MiB HHDM PDE split to 4 KiB PT, target alias RO+NX, neighbors RW+NX; global audit 0 W+X"
        );
    } else {
        kprintln!(
            "[FAIL] M2C-02: huge_split={} permissions={} user_audit={}",
            huge_leaf_was_split,
            code_permissions_ok,
            user_audit_ok
        );
        failures += 1;
    }

    // A supervisor read of a present USER page without STAC must fault under active SMAP.
    let smap_probe_result = usercopy::smap_direct_read_probe(rw_va);
    let smap_probe_ok = smap_probe_result == 1
        && idt::SMAP_PROBE_OK.load(Ordering::SeqCst)
        && (cpu::read_rflags() & cpu::RFLAGS_AC) == 0;
    if smap_probe_ok {
        kprintln!(
            "[PASS] M2C-03: Ring 0 read of USER=1 page without STAC raised protection #PF (P=1,U/S=0,W/R=0), recovered with AC=0"
        );
    } else {
        kprintln!(
            "[FAIL] M2C-03: probe_result={} flag={} AC_clear={}",
            smap_probe_result,
            idt::SMAP_PROBE_OK.load(Ordering::SeqCst),
            (cpu::read_rflags() & cpu::RFLAGS_AC) == 0
        );
        failures += 1;
    }

    // Layer 1: validated copy wrappers reject invalid ranges and permissions before touching RAM.
    let copy_buffer_ptr = core::ptr::addr_of_mut!(M2C_COPY_BUFFER) as *mut u8;
    let copy_buffer_8 = unsafe { core::slice::from_raw_parts_mut(copy_buffer_ptr, 8) };
    let valid_write = usercopy::copy_to_user(&space1, rw_va, b"AEGISM2C");
    let valid_read = usercopy::copy_from_user(&space1, copy_buffer_8, rw_va);
    let valid_content = unsafe {
        core::slice::from_raw_parts(copy_buffer_ptr as *const u8, 8) == b"AEGISM2C"
    };
    let kernel_pointer = usercopy::copy_from_user(
        &space1,
        copy_buffer_8,
        PHYS_MAP_BASE,
    ) == Err(aegis_abi::errno::Errno::EFAULT);
    let unmapped_pointer = usercopy::copy_from_user(
        &space1,
        copy_buffer_8,
        USER_MIN_ADDR + PAGE_SIZE,
    ) == Err(aegis_abi::errno::Errno::EFAULT);
    let read_only_destination = usercopy::copy_to_user(&space1, ro_va, b"x")
        == Err(aegis_abi::errno::Errno::EFAULT);
    let cross_page = usercopy::copy_from_user(
        &space1,
        copy_buffer_8,
        rw_va + PAGE_SIZE - 4,
    ) == Err(aegis_abi::errno::Errno::EFAULT);
    let overflow = usercopy::copy_from_user(
        &space1,
        copy_buffer_8,
        u64::MAX - 3,
    ) == Err(aegis_abi::errno::Errno::EFAULT);
    let long_source = unsafe {
        core::slice::from_raw_parts(
            core::ptr::addr_of!(M2C_LONG_COPY_PATTERN) as *const u8,
            M2C_LONG_COPY_PATTERN.len(),
        )
    };
    let too_long = usercopy::copy_to_user(&space1, rw_va, long_source)
        == Err(aegis_abi::errno::Errno::EINVAL);
    let zero_length = usercopy::copy_from_user(&space1, &mut [], u64::MAX).is_ok();

    if valid_write.is_ok()
        && valid_read.is_ok()
        && valid_content
        && kernel_pointer
        && unmapped_pointer
        && read_only_destination
        && cross_page
        && overflow
        && too_long
        && zero_length
    {
        kprintln!(
            "[PASS] M2C-04: validated copy matrix passed (valid RW, kernel, unmapped, RO destination, cross-page, overflow, >4096, zero-length)"
        );
    } else {
        kprintln!(
            "[FAIL] M2C-04: write={:?} read={:?} content={} kernel={} unmapped={} ro={} cross={} overflow={} too_long={} zero={}",
            valid_write,
            valid_read,
            valid_content,
            kernel_pointer,
            unmapped_pointer,
            read_only_destination,
            cross_page,
            overflow,
            too_long,
            zero_length
        );
        failures += 1;
    }

    // Layer 2: bypass validation and force actual hardware #PFs from inside REP MOVSB.
    let copy_hits_before = idt::USER_COPY_FIXUP_HITS.load(Ordering::SeqCst);
    let raw_unmapped = unsafe {
        usercopy::raw_copy_for_fault_test(
            copy_buffer_ptr,
            (USER_MIN_ADDR + PAGE_SIZE) as *const u8,
            8,
        )
    };
    let raw_read_only = unsafe {
        usercopy::raw_copy_for_fault_test(
            ro_va as *mut u8,
            M2C_COPY_PATTERN.as_ptr(),
            8,
        )
    };
    let copy_hits_after = idt::USER_COPY_FIXUP_HITS.load(Ordering::SeqCst);
    let raw_fixups_ok = raw_unmapped == aegis_abi::errno::Errno::EFAULT.negative()
        && raw_read_only == aegis_abi::errno::Errno::EFAULT.negative()
        && copy_hits_after == copy_hits_before + 2
        && (cpu::read_rflags() & cpu::RFLAGS_AC) == 0;
    if raw_fixups_ok {
        kprintln!(
            "[PASS] M2C-05: raw REP MOVSB unmapped-source and RO-destination #PFs returned -EFAULT; saved/live AC cleared, landing pad has no data-memory access"
        );
    } else {
        kprintln!(
            "[FAIL] M2C-05: raw_source={} raw_destination={} fixups={} AC_clear={}",
            raw_unmapped,
            raw_read_only,
            copy_hits_after.saturating_sub(copy_hits_before),
            (cpu::read_rflags() & cpu::RFLAGS_AC) == 0
        );
        failures += 1;
    }

    // Destroy the first address space only after switching CR3 back to the master root.
    unsafe { space1.activate_master(); }
    let space1_destroyed = space1.destroy(alloc).is_ok()
        && (mm::read_cr3() & PTE_ADDR_MASK) == master_pml4;
    let code_alias_restored = matches!(
        lookup_effective(table_access, master_pml4, hhdm_code_va),
        Some((p, true, false, false)) if p == code_frame.addr
    );
    if !space1_destroyed || !code_alias_restored {
        kprintln!(
            "[FAIL] M2-C first teardown: destroyed={} code_alias_restored={}",
            space1_destroyed,
            code_alias_restored
        );
        qemu::exit_failure();
    }

    // Snapshot after the permanent shared HHDM huge-page split; that split is a master-kernel
    // structure and must not be counted as a per-process leak.
    let free_before_space2 = alloc.free_frames();
    // Allocate P_A before the user root and intermediate page tables so it is the
    // lowest newly allocated frame. Teardown then frees P_A first, allowing the
    // deterministic lowest-free allocator to prove P_B == P_A exactly.
    let p_a = match alloc.allocate_user_frame() {
        Ok(frame) => frame,
        Err(error) => {
            kprintln!("[FAIL] M2C-06: dirty user-frame allocation failed: {:?}", error);
            qemu::exit_failure();
        }
    };
    let mut space2 = match mm::UserAddressSpace::create(alloc, master_pml4) {
        Ok(space) => space,
        Err(error) => {
            kprintln!("[FAIL] M2C-06: second address-space creation failed: {:?}", error);
            qemu::exit_failure();
        }
    };
    if space2
        .map_page(
            alloc,
            USER_MIN_ADDR,
            p_a.addr,
            PTE_USER | PTE_WRITABLE | PTE_NX,
        )
        .is_err()
    {
        kprintln!("[FAIL] M2C-06: mapping P_A as user RW+NX failed");
        qemu::exit_failure();
    }
    unsafe { space2.activate(); }
    let full_page_copy = usercopy::copy_to_user(&space2, USER_MIN_ADDR, &M2C_COPY_PATTERN).is_ok();
    let p_a_virt = (PHYS_MAP_BASE + p_a.addr) as *const u64;
    let mut dirty_pattern_ok = true;
    for i in 0..512 {
        if unsafe { core::ptr::read_volatile(p_a_virt.add(i)) } != 0xA5A5_A5A5_A5A5_A5A5 {
            dirty_pattern_ok = false;
            break;
        }
    }

    unsafe { space2.activate_master(); }
    let space2_destroyed = space2.destroy(alloc).is_ok();
    let exact_free_count = alloc.free_frames() == free_before_space2;
    let p_a_zero_after_destroy = (0..512).all(|i| unsafe {
        core::ptr::read_volatile(p_a_virt.add(i)) == 0
    });
    let p_b = alloc.allocate();
    let same_frame_reused = matches!(p_b, Ok(frame) if frame.addr == p_a.addr);
    let p_b_zero = match p_b {
        Ok(frame) => {
            let ptr = (PHYS_MAP_BASE + frame.addr) as *const u64;
            let mut zero = true;
            for i in 0..512 {
                if unsafe { core::ptr::read_volatile(ptr.add(i)) } != 0 {
                    zero = false;
                    break;
                }
            }
            let _ = alloc.deallocate(frame.addr);
            zero
        }
        Err(_) => false,
    };
    if space2_destroyed
        && exact_free_count
        && full_page_copy
        && dirty_pattern_ok
        && p_a_zero_after_destroy
        && same_frame_reused
        && p_b_zero
    {
        kprintln!(
            "[PASS] M2C-06: master-CR3 teardown freed every private table/frame (free_frames exact); P_A={:#x} scrubbed and deterministically reused as P_B with 4096 zero bytes",
            p_a.addr
        );
    } else {
        kprintln!(
            "[FAIL] M2C-06: destroyed={} exact_free={} full_copy={} dirty={} zero_after={} same_frame={} p_b_zero={}",
            space2_destroyed,
            exact_free_count,
            full_page_copy,
            dirty_pattern_ok,
            p_a_zero_after_destroy,
            same_frame_reused,
            p_b_zero
        );
        failures += 1;
    }

    // Re-run the important M2-A/M2-B architecture invariants after user mappings are gone.
    let final_scratch = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_SCRATCH) };
    let master_audit_ok = audit_master_pml4(
        table_access,
        master_pml4,
        sections,
        runtime_stack,
        final_scratch,
    )
    .is_ok();
    let seven_guards_ok = priv_stacks
        .as_array()
        .iter()
        .all(|stack| audit_kernel_stack(table_access, master_pml4, stack).is_ok());
    let features = cpu::init_security_features();
    let cpu_state_ok = features.smep_enabled
        && features.smap_enabled
        && !features.fsgsbase_enabled
        && cpu::read_tr() == SEL_TSS
        && cpu::read_gs_base() != 0;

    let bp_before = idt::BREAKPOINT_HITS.load(Ordering::SeqCst);
    idt::trigger_breakpoint();
    let bp_regression_ok = idt::BREAKPOINT_HITS.load(Ordering::SeqCst) == bp_before + 1
        && idt::BREAKPOINT_OK.load(Ordering::SeqCst);

    idt::run_m2b_db_tf_normal_probe();
    let tf_normal_clear = (cpu::read_rflags() & cpu::RFLAGS_TF) == 0;
    let gs_after_probe = idt::run_m2b_db_tf_paranoid_probe();
    let tf_paranoid_clear = (cpu::read_rflags() & cpu::RFLAGS_TF) == 0;
    let db_regression_ok = idt::DB_NORMAL_OK.load(Ordering::SeqCst)
        && idt::DB_PARANOID_OK.load(Ordering::SeqCst)
        && tf_normal_clear
        && tf_paranoid_clear
        && gs_after_probe == 0
        && cpu::read_gs_base() != 0;

    let gp_regression_ok = unsafe { idt::aegis_m2b_probe_gp() } == 1
        && idt::GP_PROBE_OK.load(Ordering::SeqCst);
    let pf_regression_ok = unsafe { idt::aegis_m2b_probe_pf_ac() } == 1
        && idt::PF_AC_PROBE_OK.load(Ordering::SeqCst)
        && (cpu::read_rflags() & cpu::RFLAGS_AC) == 0;

    if master_audit_ok
        && seven_guards_ok
        && cpu_state_ok
        && bp_regression_ok
        && db_regression_ok
        && gp_regression_ok
        && pf_regression_ok
        && m1_regression_ok
        && m2a_previous_ok
        && m2b_previous_ok
    {
        kprintln!(
            "[PASS] M2C-07: M2-A master W^X/stack guards + M2-B CPU, #BP, TF-#DB, #GP, #PF/AC + M1 regression reverified"
        );
    } else {
        kprintln!(
            "[FAIL] M2C-07: master_audit={} guards={} cpu={} bp={} db={} gp={} pf={} m1={} prior_m2a={} prior_m2b={}",
            master_audit_ok,
            seven_guards_ok,
            cpu_state_ok,
            bp_regression_ok,
            db_regression_ok,
            gp_regression_ok,
            pf_regression_ok,
            m1_regression_ok,
            m2a_previous_ok,
            m2b_previous_ok
        );
        failures += 1;
    }

    failures
}

/// Live M2D-03 loader acceptance gates. This remains Ring 0: it loads, inspects, audits,
/// and tears down the user address space without entering CPL3 or executing its UD2 probe.
fn run_m2d03_gates(
    alloc: &mut PhysFrameAllocator,
    master_pml4: u64,
    sections: &KernelSectionLayout,
    user_module: BootModule,
) -> u32 {
    let mut failures = 0u32;
    let master = master_pml4 & PTE_ADDR_MASK;
    if (mm::read_cr3() & PTE_ADDR_MASK) != master {
        kprintln!("[FAIL] M2D-03: master CR3 is not active before image load");
        return 1;
    }

    // Warm the next free executable HHDM huge-page region before taking the transaction baseline.
    // The resulting shared master mapping split is permanent infrastructure, not a per-image leak.
    let mut warm_space = match mm::UserAddressSpace::create(alloc, master) {
        Ok(space) => space,
        Err(error) => {
            kprintln!("[FAIL] M2D-03: HHDM split warmup address-space creation: {:?}", error);
            return 1;
        }
    };
    let warm_frame = match allocate_frame_with_2m_hhdm_alias(alloc, master) {
        Ok(frame) => frame,
        Err(error) => {
            kprintln!("[FAIL] M2D-03: HHDM split warmup frame allocation: {:?}", error);
            let _ = warm_space.destroy(alloc);
            return 1;
        }
    };
    if let Err(error) = warm_space.map_page(alloc, USER_MIN_ADDR, warm_frame.addr, PTE_USER) {
        let _ = mm::free_and_scrub_frame(alloc, warm_frame.addr);
        let _ = warm_space.destroy(alloc);
        kprintln!("[FAIL] M2D-03: HHDM split warmup RX map: {:?}", error);
        return 1;
    }
    if let Err(error) = warm_space.destroy(alloc) {
        kprintln!("[FAIL] M2D-03: HHDM split warmup teardown: {:?}", error);
        return 1;
    }

    let free_before_load = alloc.free_frames();
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_SCRATCH) };
    let image = match crate::loader::load_user_module(
        user_module,
        alloc,
        master,
        sections,
        scratch,
    ) {
        Ok(image) => image,
        Err(error) => {
            let exact_rollback = alloc.free_frames() == free_before_load;
            kprintln!(
                "[FAIL] M2D-03: transactional module load failed: {:?} (free_frames_restored={})",
                error,
                exact_rollback
            );
            return 1;
        }
    };

    let mut access = mm::HhdmTableAccess;
    let entry_ok = image.entry == USER_MIN_ADDR;
    let stack_top_ok = image.user_stack_top == USER_STACK_TOP;
    let code = lookup_effective(&access, image.root_phys, USER_MIN_ADDR);
    let code_mapping_ok = matches!(code, Some((_, false, true, true)));
    let mut code_phys = 0u64;
    if let Some((phys, _, _, _)) = code {
        code_phys = phys;
    }
    let code_alias_ok = code.and_then(|(phys, _, _, _)| {
        lookup_effective(&access, master, PHYS_MAP_BASE + phys)
    }).is_some_and(|(phys, writable, executable, user)| {
        Some(phys) == code.map(|mapping| mapping.0) && !writable && !executable && !user
    });
    let code_bytes_ok = unsafe { mm::hhdm_slice(code_phys, PAGE_SIZE as usize) }
        .map(|bytes| {
            bytes.get(0x0C..0x0E).is_some_and(|opcode| opcode == [0x0F, 0x0B])
        })
        .unwrap_or(false);

    let ro = lookup_effective(&access, image.root_phys, USER_MIN_ADDR + PAGE_SIZE);
    let ro_mapping_ok = matches!(ro, Some((_, false, false, true)));
    let ro_bytes_ok = ro.and_then(|(phys, _, _, _)| unsafe {
        mm::hhdm_slice(phys, PAGE_SIZE as usize).map(|bytes| bytes[0] == 0x52)
    }).unwrap_or(false);

    let rw = lookup_effective(&access, image.root_phys, USER_MIN_ADDR + 2 * PAGE_SIZE);
    let rw_mapping_ok = matches!(rw, Some((_, true, false, true)));
    let rw_data_and_bss_ok = rw.and_then(|(phys, _, _, _)| unsafe {
        mm::hhdm_slice(phys, PAGE_SIZE as usize).map(|bytes| {
            bytes[0] == 0x57
                && bytes.get(0x10..0x20).is_some_and(|bss| bss.iter().all(|byte| *byte == 0))
        })
    }).unwrap_or(false);

    let mut stack_pages_ok = true;
    for page in 0..16u64 {
        let va = USER_STACK_BOTTOM + page * PAGE_SIZE;
        if !matches!(
            lookup_effective(&access, image.root_phys, va),
            Some((_, true, false, true))
        ) {
            stack_pages_ok = false;
            break;
        }
    }
    let guards_ok = lookup_effective(&access, image.root_phys, USER_STACK_GUARD_BASE).is_none()
        && lookup_effective(&access, image.root_phys, 0).is_none()
        && lookup_effective(&access, image.root_phys, USER_MIN_ADDR - PAGE_SIZE).is_none()
        && lookup_effective(&access, image.root_phys, USER_RESERVED_GAP_START).is_none()
        && lookup_effective(&access, image.root_phys, USER_RESERVED_GAP_END).is_none();

    let audit_ok = aegis_core::paging::audit_user_pml4(
        &access,
        image.root_phys,
        master,
        sections,
        scratch,
    )
    .is_ok();

    let mapping_checks_ok = entry_ok
        && stack_top_ok
        && code_mapping_ok
        && code_alias_ok
        && code_bytes_ok
        && ro_mapping_ok
        && ro_bytes_ok
        && rw_mapping_ok
        && rw_data_and_bss_ok
        && stack_pages_ok
        && guards_ok
        && audit_ok;

    if !mapping_checks_ok {
        kprintln!(
            "[FAIL] M2D-03: verify entry={} stack_top={} RX={} RX_alias={} UD2={} RO={} RO_byte={} RW={} data+BSS={} stack16={} guards={} audit={}",
            entry_ok,
            stack_top_ok,
            code_mapping_ok,
            code_alias_ok,
            code_bytes_ok,
            ro_mapping_ok,
            ro_bytes_ok,
            rw_mapping_ok,
            rw_data_and_bss_ok,
            stack_pages_ok,
            guards_ok,
            audit_ok
        );
        failures += 1;
    }

    let destroy_result = crate::loader::destroy_user_image(&image, alloc, master);
    let exact_free_frames = alloc.free_frames() == free_before_load;
    let code_alias_restored = code != None && lookup_effective(
        &access,
        master,
        PHYS_MAP_BASE + code_phys,
    ).is_some_and(|(phys, writable, executable, user)| {
        phys == code_phys && writable && !executable && !user
    });
    let code_frame_scrubbed = unsafe { mm::hhdm_slice(code_phys, PAGE_SIZE as usize) }
        .map(|bytes| bytes.iter().all(|byte| *byte == 0))
        .unwrap_or(false);

    let truncated_result = if (user_module.end - user_module.start) >= 63 {
        let truncated = unsafe { mm::hhdm_slice(user_module.start, 63) };
        match truncated {
            Some(bytes) => {
                let before = alloc.free_frames();
                let result = crate::loader::load_user_elf_bytes(
                    bytes,
                    alloc,
                    master,
                    sections,
                    scratch,
                );
                matches!(
                    result,
                    Err(crate::loader::KernelLoaderError::Image(
                        ElfLoadError::Elf(ElfError::BufferTooSmall)
                    ))
                ) && alloc.free_frames() == before
            }
            None => false,
        }
    } else {
        false
    };

    let teardown_ok = destroy_result.is_ok()
        && exact_free_frames
        && code_alias_restored
        && code_frame_scrubbed
        && truncated_result;
    if teardown_ok && mapping_checks_ok {
        kprintln!(
            "[PASS] M2D-03: named ELF loaded RX/RO/RW+BSS, 64 KiB RW+NX stack and guards verified, W^X audit passed, master-CR3 teardown restored aliases/scrubbed frames, exact free-frame baseline and truncated-ELF rollback passed"
        );
    } else {
        kprintln!(
            "[FAIL] M2D-03: destroy={:?} exact_free={} RX_alias_restored={} RX_frame_zero={} truncated_rollback={} mapping_checks={}",
            destroy_result,
            exact_free_frames,
            code_alias_restored,
            code_frame_scrubbed,
            truncated_result,
            mapping_checks_ok
        );
        failures += 1;
    }

    failures
}


/// Live M2D-04 (controlled CPL=3 entry & Ring 3 trap invariants) and M2D-05 (explicit
/// terminal ExceptionDisposition, master-CR3 switch, and kernel-continuation teardown).
fn run_m2d04_05_gates(
    alloc: &mut PhysFrameAllocator,
    master_pml4: u64,
    sections: &KernelSectionLayout,
    runtime_stack: &StackAllocation,
    priv_stacks: &gdt::PrivilegeStacks,
    per_cpu_addr: u64,
    user_module: BootModule,
) -> (u32, u32) {
    let mut m2d04_failures = 0u32;
    let mut m2d05_failures = 0u32;
    let master = master_pml4 & PTE_ADDR_MASK;

    // 1. Interrupt safety before entering CPL=3 with RFLAGS = 0x202 (IF = 1):
    //    mask & read back both 8259 PICs, hardware-disable LAPIC, and verify all 256 IDT gates.
    let irq_safety = cpu::mask_external_interrupts_for_ring3();
    let idt_all_present = idt::all_idt_entries_present_dpl0();
    if !irq_safety.is_safe_for_ring3_if1() || !idt_all_present {
        kprintln!(
            "[FAIL] M2D-04: interrupt safety failed pic1={:#x} pic2={:#x} apic_present={} apic_en={} idt_256={}",
            irq_safety.pic1_mask,
            irq_safety.pic2_mask,
            irq_safety.apic_present,
            irq_safety.apic_global_enabled,
            idt_all_present
        );
        return (1, 1);
    }

    // 2. Load the validated named user ELF cleanly on MASTER_PML4_PHYS.
    let free_before_load = alloc.free_frames();
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_SCRATCH) };
    let image = match crate::loader::load_user_module(
        user_module,
        alloc,
        master,
        sections,
        scratch,
    ) {
        Ok(img) => img,
        Err(error) => {
            kprintln!("[FAIL] M2D-04: failed loading user ELF before CPL=3 entry: {:?}", error);
            return (1, 1);
        }
    };

    let access = mm::HhdmTableAccess;
    let code_phys = match lookup_effective(&access, image.root_phys, USER_MIN_ADDR) {
        Some((phys, false, true, true)) => phys,
        other => {
            kprintln!("[FAIL] M2D-04: unexpected code mapping before CPL=3 entry: {:?}", other);
            let _ = crate::loader::destroy_user_image(&image, alloc, master);
            return (1, 1);
        }
    };
    let stack_top_page_va = USER_STACK_TOP - PAGE_SIZE;
    let stack_top_phys = match lookup_effective(&access, image.root_phys, stack_top_page_va) {
        Some((phys, true, false, true)) => phys,
        other => {
            kprintln!("[FAIL] M2D-04: unexpected top stack page mapping: {:?}", other);
            let _ = crate::loader::destroy_user_image(&image, alloc, master);
            return (1, 1);
        }
    };

    // 3. Enter genuine hardware CPL=3 via iretq and capture trap telemetry + post-return state.
    let outcome = match crate::usermode::run_m2d_user_probe(
        &image,
        master,
        runtime_stack,
        priv_stacks,
    ) {
        Ok(o) => o,
        Err(err) => {
            kprintln!("[FAIL] M2D-04: Ring 3 trampoline preflight failed: {:?}", err);
            let _ = crate::loader::destroy_user_image(&image, alloc, master);
            return (1, 1);
        }
    };

    // Verify physical user stack top qword was written by CPL=3 `push rax` before scrubbing!
    let user_stack_push_observed = unsafe { mm::hhdm_slice(stack_top_phys, PAGE_SIZE as usize) }
        .and_then(|page| page.get(4088..4096))
        .map(|slot| {
            u64::from_le_bytes([
                slot[0], slot[1], slot[2], slot[3], slot[4], slot[5], slot[6], slot[7],
            ]) == crate::usermode::M2D_EXPECTED_STACK_SENTINEL
        })
        .unwrap_or(false);

    let r = outcome.trap_report;
    let m2d04_ok = r.passed
        && r.trap_count == 1
        && r.armed_when_hit
        && r.vector == 6
        && r.error_code == 0
        && r.cs == SEL_USER_CODE as u64
        && r.ss == SEL_USER_DATA as u64
        && r.rip == crate::usermode::M2D_EXPECTED_UD2_RIP
        && r.rsp == USER_STACK_TOP
        && r.rbx == crate::usermode::M2D_EXPECTED_STACK_SENTINEL
        && r.rflags == crate::usermode::M2D_EXPECTED_USER_RFLAGS
        && r.active_cr3 == image.root_phys
        && r.on_rsp0
        && r.did_swapgs == 1
        && r.gs_base_in_handler == per_cpu_addr
        && r.abi_aligned
        && r.live_ac_clear
        && r.ud2_bytes_ok
        && user_stack_push_observed;

    if m2d04_ok {
        kprintln!(
            "[PASS] M2D-04: genuine CPL=3 #UD verified (CS={:#x} SS={:#x} RIP={:#x} [0F 0B] RSP={:#x} RBX={:#x} RFLAGS={:#x} CR3={:#x} RSP0=ok did_swapgs=1 GS={:#x} PIC=0xFF/0xFF LAPIC=off)",
            r.cs,
            r.ss,
            r.rip,
            r.rsp,
            r.rbx,
            r.rflags,
            r.active_cr3,
            r.gs_base_in_handler
        );
    } else {
        kprintln!(
            "[FAIL] M2D-04: passed={} count={} armed={} vec={} err={} cs={:#x} ss={:#x} rip={:#x} rsp={:#x} rbx={:#x} rflags={:#x} cr3={:#x} rsp0={} swapgs={} gs={:#x} ud2={:02x?}/{} stk_push={}",
            r.passed,
            r.trap_count,
            r.armed_when_hit,
            r.vector,
            r.error_code,
            r.cs,
            r.ss,
            r.rip,
            r.rsp,
            r.rbx,
            r.rflags,
            r.active_cr3,
            r.on_rsp0,
            r.did_swapgs,
            r.gs_base_in_handler,
            r.ud2_bytes,
            r.ud2_bytes_ok,
            user_stack_push_observed
        );
        m2d04_failures += 1;
    }

    // 4. M2D-05: Kernel continuation invariants + master-CR3 teardown + zero-leak scrub proof.
    let destroy_ok = crate::loader::destroy_user_image(&image, alloc, master).is_ok();
    let exact_free_frames = alloc.free_frames() == free_before_load;
    let code_alias_restored = lookup_effective(&access, master, PHYS_MAP_BASE + code_phys)
        .is_some_and(|(phys, writable, executable, user)| {
            phys == code_phys && writable && !executable && !user
        });
    let code_scrubbed = unsafe { mm::hhdm_slice(code_phys, PAGE_SIZE as usize) }
        .map(|page| page.iter().all(|b| *b == 0))
        .unwrap_or(false);
    let stack_scrubbed = unsafe { mm::hhdm_slice(stack_top_phys, PAGE_SIZE as usize) }
        .map(|page| page.iter().all(|b| *b == 0))
        .unwrap_or(false);

    let continuation_ok = outcome.trampoline_status == 1
        && outcome.post_cr3 == master
        && outcome.post_gs_base == per_cpu_addr
        && outcome.post_kernel_gs_base == 0
        && outcome.post_cs == SEL_KERNEL_CODE
        && outcome.post_ss == SEL_KERNEL_DATA
        && outcome.on_kernel_caller_stack
        && (outcome.post_rflags & (cpu::RFLAGS_IF | cpu::RFLAGS_AC)) == 0
        && !crate::usermode::probe_is_armed()
        && r.trap_count == 1;

    if continuation_ok
        && destroy_ok
        && exact_free_frames
        && code_alias_restored
        && code_scrubbed
        && stack_scrubbed
    {
        kprintln!(
            "[PASS] M2D-05: explicit terminal disposition resumed Ring 0 (CS={:#x} SS={:#x} CR3={:#x} GS={:#x} IF=0 AC=0 trap_count=1); user image torn down, code+stack scrubbed, HHDM alias RW+NX restored, free_frames={} exact",
            outcome.post_cs,
            outcome.post_ss,
            outcome.post_cr3,
            outcome.post_gs_base,
            alloc.free_frames()
        );
    } else {
        kprintln!(
            "[FAIL] M2D-05: status={} cont={} cr3={:#x} gs={:#x} kgs={:#x} cs={:#x} ss={:#x} stk={} rflags={:#x} destroy={} free_exact={} alias={} code_zero={} stack_zero={}",
            outcome.trampoline_status,
            continuation_ok,
            outcome.post_cr3,
            outcome.post_gs_base,
            outcome.post_kernel_gs_base,
            outcome.post_cs,
            outcome.post_ss,
            outcome.on_kernel_caller_stack,
            outcome.post_rflags,
            destroy_ok,
            exact_free_frames,
            code_alias_restored,
            code_scrubbed,
            stack_scrubbed
        );
        m2d05_failures += 1;
    }

    (m2d04_failures, m2d05_failures)
}

/// Live M2D-06 post-CPL3 full regression verification (master W^X, 7 guards, CPU/TR/GS,
/// and live M2-B hardware exception probes after Ring 3 execution and teardown).
#[allow(clippy::too_many_arguments)]
fn run_m2d06_regression(
    table_access: &mm::HhdmTableAccess,
    master_pml4: u64,
    sections: &KernelSectionLayout,
    runtime_stack: &StackAllocation,
    priv_stacks: &gdt::PrivilegeStacks,
    per_cpu_addr: u64,
    prior_abc_ok: bool,
    prior_m2d_ok: bool,
) -> u32 {
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_SCRATCH) };
    let master_audit_ok = audit_master_pml4(
        table_access,
        master_pml4,
        sections,
        runtime_stack,
        scratch,
    )
    .is_ok();
    let seven_guards_ok = priv_stacks
        .as_array()
        .iter()
        .all(|stack| audit_kernel_stack(table_access, master_pml4, stack).is_ok());

    let cr4 = cpu::read_cr4();
    let cpu_ok = (cr4 & cpu::CR4_SMEP) != 0
        && (cr4 & cpu::CR4_SMAP) != 0
        && (cr4 & cpu::CR4_FSGSBASE) == 0
        && cpu::read_tr() == SEL_TSS
        && cpu::read_gs_base() == per_cpu_addr
        && (mm::read_cr3() & PTE_ADDR_MASK) == (master_pml4 & PTE_ADDR_MASK);

    let bp_before = idt::BREAKPOINT_HITS.load(Ordering::SeqCst);
    idt::trigger_breakpoint();
    let bp_ok = idt::BREAKPOINT_HITS.load(Ordering::SeqCst) == bp_before + 1
        && idt::BREAKPOINT_OK.load(Ordering::SeqCst);

    idt::run_m2b_db_tf_normal_probe();
    let tf_norm = (cpu::read_rflags() & cpu::RFLAGS_TF) == 0;
    let gs_post = idt::run_m2b_db_tf_paranoid_probe();
    let tf_par = (cpu::read_rflags() & cpu::RFLAGS_TF) == 0;
    let db_ok = idt::DB_NORMAL_OK.load(Ordering::SeqCst)
        && idt::DB_PARANOID_OK.load(Ordering::SeqCst)
        && tf_norm
        && tf_par
        && gs_post == 0
        && cpu::read_gs_base() == per_cpu_addr;

    let gp_ok = unsafe { idt::aegis_m2b_probe_gp() } == 1 && idt::GP_PROBE_OK.load(Ordering::SeqCst);
    let pf_ok = unsafe { idt::aegis_m2b_probe_pf_ac() } == 1
        && idt::PF_AC_PROBE_OK.load(Ordering::SeqCst)
        && (cpu::read_rflags() & cpu::RFLAGS_AC) == 0;

    if master_audit_ok
        && seven_guards_ok
        && cpu_ok
        && bp_ok
        && db_ok
        && gp_ok
        && pf_ok
        && prior_abc_ok
        && prior_m2d_ok
    {
        kprintln!(
            "[PASS] M2D-06: post-CPL3 regression passed (master W^X 0 aliases, 7/7 guards, SMEP/SMAP/TR/GS, #BP/TF-#DB/#GP/#PF+AC, M2-A/B/C/D03-05 clean)"
        );
        0
    } else {
        kprintln!(
            "[FAIL] M2D-06: master_audit={} guards={} cpu={} bp={} db={} gp={} pf={} abc={} d03_05={}",
            master_audit_ok,
            seven_guards_ok,
            cpu_ok,
            bp_ok,
            db_ok,
            gp_ok,
            pf_ok,
            prior_abc_ok,
            prior_m2d_ok
        );
        1
    }
}
