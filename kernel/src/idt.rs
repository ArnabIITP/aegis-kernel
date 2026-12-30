//! Normalized 32-Vector x86_64 IDT with Dedicated IST1..IST5 & M2-B Verification Hooks.

use crate::cpu::{read_cr2, read_gs_base, read_rflags, smap_enabled, RFLAGS_AC, RFLAGS_TF};
use crate::gdt::{PrivilegeStacks, AEGIS_PER_CPU_ADDR};
use aegis_core::arch_desc::{
    ExceptionFrame, IST_DB, IST_DF, IST_GP, IST_MC, IST_NMI, SEL_KERNEL_CODE,
};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

extern "C" {
    static AEGIS_ISR_TABLE: [u64; 32];
    static aegis_m2b_gp_fault_site: u8;
    static aegis_m2b_gp_recover: u8;
    static aegis_m2b_pf_fault_site: u8;
    static aegis_m2b_pf_recover: u8;
    static __aegis_user_copy_start: u8;
    static __aegis_user_copy_end: u8;
    static __aegis_user_copy_fault: u8;
    static aegis_m2c_smap_probe_site: u8;
    static aegis_m2c_smap_probe_recover: u8;

    fn aegis_m2b_trigger_db_tf_normal();
    fn aegis_m2b_probe_paranoid_gs_db_tf() -> u64;
    pub fn aegis_m2b_probe_gp() -> u64;
    pub fn aegis_m2b_probe_pf_ac() -> u64;
}

pub static BREAKPOINT_HITS: AtomicU64 = AtomicU64::new(0);
pub static BREAKPOINT_OK: AtomicBool = AtomicBool::new(false);

/// One-shot arming gate for controlled M2B-03 hardware #DB single-step probes:
/// 0 = disarmed (any #DB is fatal), 1 = armed normal kernel-GS, 2 = armed paranoid user-GS.
static DB_PROBE_MODE: AtomicU64 = AtomicU64::new(0);
pub static DB_NORMAL_OK: AtomicBool = AtomicBool::new(false);
pub static DB_PARANOID_OK: AtomicBool = AtomicBool::new(false);

pub fn run_m2b_db_tf_normal_probe() {
    DB_PROBE_MODE.store(1, Ordering::SeqCst);
    unsafe {
        aegis_m2b_trigger_db_tf_normal();
    }
}

pub fn run_m2b_db_tf_paranoid_probe() -> u64 {
    DB_PROBE_MODE.store(2, Ordering::SeqCst);
    unsafe { aegis_m2b_probe_paranoid_gs_db_tf() }
}
pub static GP_PROBE_OK: AtomicBool = AtomicBool::new(false);
pub static PF_AC_PROBE_OK: AtomicBool = AtomicBool::new(false);

/// Number of raw REP MOVSB faults routed through the M2-C user-copy fixup.
pub static USER_COPY_FIXUP_HITS: AtomicU64 = AtomicU64::new(0);
static SMAP_PROBE_ARMED: AtomicBool = AtomicBool::new(false);
static SMAP_PROBE_EXPECTED_ADDR: AtomicU64 = AtomicU64::new(0);
pub static SMAP_PROBE_OK: AtomicBool = AtomicBool::new(false);

pub fn arm_m2c_smap_probe(user_addr: u64) {
    SMAP_PROBE_EXPECTED_ADDR.store(user_addr, Ordering::SeqCst);
    SMAP_PROBE_OK.store(false, Ordering::SeqCst);
    SMAP_PROBE_ARMED.store(true, Ordering::SeqCst);
}

pub fn disarm_m2c_smap_probe() {
    SMAP_PROBE_ARMED.store(false, Ordering::SeqCst);
}

static mut REGISTERED_STACKS: Option<PrivilegeStacks> = None;

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn set_handler(&mut self, handler_addr: u64, ist: u8, type_attr: u8) {
        self.offset_low = (handler_addr & 0xFFFF) as u16;
        self.selector = SEL_KERNEL_CODE;
        self.ist = ist & 0x7;
        self.type_attr = type_attr;
        self.offset_mid = ((handler_addr >> 16) & 0xFFFF) as u16;
        self.offset_high = ((handler_addr >> 32) & 0xFFFF_FFFF) as u32;
        self.zero = 0;
    }
}

#[repr(C, packed)]
struct IdtDescriptor {
    limit: u16,
    base: u64,
}

static mut IDT: [IdtEntry; 256] = [IdtEntry::missing(); 256];

/// Early higher-half IDT initialization (before IST/TSS allocation in M2-B).
/// Uses IST=0 until `install_m2b_ist_idt()` activates dedicated IST1..IST5 stacks.
pub fn init_early() {
    unsafe {
        let idt = &mut *core::ptr::addr_of_mut!(IDT);
        for (vec, entry) in idt.iter_mut().enumerate().take(32) {
            entry.set_handler(AEGIS_ISR_TABLE[vec], 0, 0x8E);
        }
        load_idt();
    }
}

/// Full M2-B IDT activation wiring IST1..IST5 (#DF, NMI, #MC, #DB, #GP) after `ltr 0x28`.
pub fn install_m2b_ist_idt(stacks: PrivilegeStacks) {
    unsafe {
        REGISTERED_STACKS = Some(stacks);
        let idt = &mut *core::ptr::addr_of_mut!(IDT);
        for (vec, entry) in idt.iter_mut().enumerate().take(32) {
            let ist = match vec {
                8 => IST_DF,
                2 => IST_NMI,
                18 => IST_MC,
                1 => IST_DB,
                13 => IST_GP,
                _ => 0,
            };
            entry.set_handler(AEGIS_ISR_TABLE[vec], ist, 0x8E);
        }
        load_idt();
    }
}

unsafe fn load_idt() {
    let desc = IdtDescriptor {
        limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
        base: core::ptr::addr_of!(IDT) as u64,
    };
    asm!("lidt [{}]", in(reg) &desc, options(readonly, nostack, preserves_flags));
}

pub fn trigger_breakpoint() {
    unsafe {
        asm!("int3", options(nomem, nostack));
    }
}

#[no_mangle]
pub extern "C" fn rust_exception_dispatch(frame: &mut ExceptionFrame, pre_call_rsp: u64) {
    let frame_addr = (frame as *const ExceptionFrame) as u64;
    let abi_aligned = pre_call_rsp.is_multiple_of(16);
    let stacks = unsafe { REGISTERED_STACKS };
    let expected_gs = unsafe { AEGIS_PER_CPU_ADDR };

    match frame.vector {
        3 => {
            // #BP (Breakpoint)
            BREAKPOINT_HITS.fetch_add(1, Ordering::SeqCst);
            if abi_aligned
                && frame.error_code == 0
                && frame.cs == SEL_KERNEL_CODE as u64
                && frame.did_swapgs == 0
            {
                BREAKPOINT_OK.store(true, Ordering::SeqCst);
            }
        }
        1 => {
            // #DB (Hardware RFLAGS.TF Single-Step Exception, IST4, Paranoid GS)
            let mode = DB_PROBE_MODE.swap(0, Ordering::SeqCst);
            let on_ist4 = stacks
                .map(|s| s.ist_db.contains_rsp(frame_addr) && !s.ist_db.in_guard_page(frame_addr))
                .unwrap_or(false);
            let gs_ok = expected_gs != 0 && read_gs_base() == expected_gs;
            let saved_tf_set = (frame.rflags & RFLAGS_TF) != 0;
            let live_tf_clear = (read_rflags() & RFLAGS_TF) == 0;
            let base_ok = abi_aligned
                && frame.error_code == 0
                && on_ist4
                && gs_ok
                && saved_tf_set
                && live_tf_clear;
            if mode == 1 && base_ok && frame.did_swapgs == 0 {
                // Clear saved TF strictly for our armed one-shot probe before iretq
                frame.rflags &= !RFLAGS_TF;
                DB_NORMAL_OK.store(true, Ordering::SeqCst);
            } else if mode == 2 && base_ok && frame.did_swapgs == 1 {
                // Clear saved TF strictly for our armed one-shot probe before iretq
                frame.rflags &= !RFLAGS_TF;
                DB_PARANOID_OK.store(true, Ordering::SeqCst);
            } else {
                crate::kprintln!(
                    "[FAIL] #DB invariant failure: mode={} aligned={} ist4={} gs_ok={} saved_tf={} live_tf_clear={} did_swapgs={} err={}",
                    mode,
                    abi_aligned,
                    on_ist4,
                    gs_ok,
                    saved_tf_set,
                    live_tf_clear,
                    frame.did_swapgs,
                    frame.error_code
                );
                crate::qemu::exit_failure();
            }
        }
        13 => {
            // #GP (General Protection Fault, IST5, Paranoid GS)
            let gp_site = core::ptr::addr_of!(aegis_m2b_gp_fault_site) as u64;
            let gp_rec = core::ptr::addr_of!(aegis_m2b_gp_recover) as u64;
            let on_ist5 = stacks
                .map(|s| s.ist_gp.contains_rsp(frame_addr) && !s.ist_gp.in_guard_page(frame_addr))
                .unwrap_or(false);
            let gs_ok = expected_gs != 0 && read_gs_base() == expected_gs;
            if frame.rip == gp_site && abi_aligned && on_ist5 && gs_ok && frame.did_swapgs == 0 {
                GP_PROBE_OK.store(true, Ordering::SeqCst);
                frame.rip = gp_rec;
                return;
            }
            crate::kprintln!(
                "[AEGIS-KERNEL] FATAL #GP vec=13 err={:#x} rip={:#x} cs={:#x} rsp={:#x} on_ist5={}",
                frame.error_code,
                frame.rip,
                frame.cs,
                frame.rsp,
                on_ist5
            );
            crate::qemu::exit_failure();
        }
        14 => {
            // #PF (Page Fault). M2-C checks the assembly fault interval before legacy probes.
            let cr2 = read_cr2();
            let copy_start = core::ptr::addr_of!(__aegis_user_copy_start) as u64;
            let copy_end = core::ptr::addr_of!(__aegis_user_copy_end) as u64;
            let copy_fault = core::ptr::addr_of!(__aegis_user_copy_fault) as u64;
            if frame.rip >= copy_start && frame.rip < copy_end {
                let live_ac_clear = (read_rflags() & RFLAGS_AC) == 0;
                let saved_ac_set = (frame.rflags & RFLAGS_AC) != 0;
                if abi_aligned && live_ac_clear && (!smap_enabled() || saved_ac_set)
                    && frame.did_swapgs == 0
                {
                    // Must clear the saved AC bit as IRETQ restores it from this frame.
                    frame.rflags &= !RFLAGS_AC;
                    // Fixup landing pad uses saved RAX as a one-bit SMAP-active marker,
                    // avoiding any memory access while recovering from the fault.
                    frame.rax = if smap_enabled() { 1 } else { 0 };
                    frame.rip = copy_fault;
                    USER_COPY_FIXUP_HITS.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                crate::kprintln!(
                    "[FAIL] M2-C user-copy #PF fixup invariant: aligned={} live_ac_clear={} saved_ac_set={} smap={} rip={:#x} cr2={:#x}",
                    abi_aligned,
                    live_ac_clear,
                    saved_ac_set,
                    smap_enabled(),
                    frame.rip,
                    cr2
                );
                crate::qemu::exit_failure();
            }

            let smap_site = core::ptr::addr_of!(aegis_m2c_smap_probe_site) as u64;
            let smap_recover = core::ptr::addr_of!(aegis_m2c_smap_probe_recover) as u64;
            if frame.rip == smap_site {
                let armed = SMAP_PROBE_ARMED.swap(false, Ordering::SeqCst);
                let expected = SMAP_PROBE_EXPECTED_ADDR.load(Ordering::SeqCst);
                let error_is_supervisor_protection_read = (frame.error_code & 0x7) == 0x1;
                let live_ac_clear = (read_rflags() & RFLAGS_AC) == 0;
                let saved_ac_clear = (frame.rflags & RFLAGS_AC) == 0;
                if armed
                    && smap_enabled()
                    && abi_aligned
                    && frame.did_swapgs == 0
                    && cr2 == expected
                    && error_is_supervisor_protection_read
                    && live_ac_clear
                    && saved_ac_clear
                {
                    frame.rip = smap_recover;
                    SMAP_PROBE_OK.store(true, Ordering::SeqCst);
                    return;
                }
                crate::kprintln!(
                    "[FAIL] M2-C SMAP enforcement invariant: armed={} aligned={} cr2={:#x} expected={:#x} err={:#x} live_ac_clear={} saved_ac_clear={}",
                    armed,
                    abi_aligned,
                    cr2,
                    expected,
                    frame.error_code,
                    live_ac_clear,
                    saved_ac_clear
                );
                crate::qemu::exit_failure();
            }

            let pf_site = core::ptr::addr_of!(aegis_m2b_pf_fault_site) as u64;
            let pf_rec = core::ptr::addr_of!(aegis_m2b_pf_recover) as u64;
            if frame.rip == pf_site {
                let live_ac_clear = (read_rflags() & RFLAGS_AC) == 0;
                let saved_ac_was_set = (frame.rflags & RFLAGS_AC) != 0;
                let cr2_ok = cr2 == 0x1000;
                if abi_aligned && live_ac_clear && saved_ac_was_set && cr2_ok && frame.did_swapgs == 0 {
                    // M2_SPEC v0.2.2 Section 4.2: clear AC in saved RFLAGS before iretq fixup
                    frame.rflags &= !RFLAGS_AC;
                    frame.rip = pf_rec;
                    PF_AC_PROBE_OK.store(true, Ordering::SeqCst);
                    return;
                }
                crate::kprintln!(
                    "[FAIL] #PF AC probe invariant failed: aligned={} live_ac_clear={} saved_ac_was_set={} cr2={:#x}",
                    abi_aligned,
                    live_ac_clear,
                    saved_ac_was_set,
                    cr2
                );
                crate::qemu::exit_failure();
            }
            crate::kprintln!(
                "[AEGIS-KERNEL] FATAL #PF cr2={:#x} err={:#x} rip={:#x} cs={:#x} rsp={:#x}",
                cr2,
                frame.error_code,
                frame.rip,
                frame.cs,
                frame.rsp
            );
            crate::qemu::exit_failure();
        }
        _ => {
            crate::kprintln!(
                "[AEGIS-KERNEL] FATAL EXCEPTION vec={} err={:#x} rip={:#x} cs={:#x} rflags={:#x} rsp={:#x}",
                frame.vector,
                frame.error_code,
                frame.rip,
                frame.cs,
                frame.rflags,
                frame.rsp
            );
            crate::qemu::exit_failure();
        }
    }
}
