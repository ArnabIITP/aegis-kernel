//! Controlled CPL=3 Entry & Explicit Kernel Continuation State (M2D-04 / M2D-05).
//!
//! Owns the trusted Ring 0 continuation saved before `iretq` and the one-shot M2-D Ring 3
//! trap expectation/telemetry record. Keeps allocator ownership strictly outside exception
//! dispatch: the handler switches CR3 back to MASTER_PML4_PHYS and returns
//! `ExceptionDisposition::ResumeKernelAfterUserTermination`; the resumed kernel caller then
//! runs `destroy_user_image()` and verifies exact free-frame recovery.

use crate::cpu::{self, RFLAGS_AC, RFLAGS_IF};
use crate::gdt::{self, PrivilegeStacks, AEGIS_PER_CPU_ADDR};
use crate::mm;
use aegis_abi::layout::{StackAllocation, USER_STACK_BOTTOM, USER_STACK_TOP};
use aegis_core::arch_desc::{ExceptionFrame, SEL_KERNEL_CODE, SEL_KERNEL_DATA, SEL_TSS};
use aegis_core::loader::LoadedUserImage;
use aegis_core::paging::PTE_ADDR_MASK;
use core::sync::atomic::{AtomicBool, Ordering};

pub const M2D_EXPECTED_UD2_RIP: u64 = 0x0040_000C;
pub const M2D_EXPECTED_STACK_SENTINEL: u64 = 0xAE61_5000_0000_002D;
pub const M2D_EXPECTED_USER_RFLAGS: u64 = 0x202;

extern "C" {
    fn aegis_enter_user_m2d(entry_rip: u64, user_rsp: u64, cont: *mut KernelContinuation) -> u64;
}

/// Trusted Ring 0 continuation state saved before `iretq` (exact offsets used by `usermode.S`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KernelContinuation {
    pub rip: u64, // +0
    pub rsp: u64, // +8
    pub rbx: u64, // +16
    pub rbp: u64, // +24
    pub r12: u64, // +32
    pub r13: u64, // +40
    pub r14: u64, // +48
    pub r15: u64, // +56
}

impl KernelContinuation {
    pub const fn empty() -> Self {
        Self {
            rip: 0,
            rsp: 0,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct M2dProbeExpectation {
    pub user_cr3: u64,
    pub master_cr3: u64,
    pub expected_rip: u64,
    pub rx_vaddr_start: u64,
    pub rx_init_end: u64,
    pub expected_rsp: u64,
    pub expected_rbx: u64,
    pub expected_rflags: u64,
    pub user_stack_bottom: u64,
    pub user_stack_top: u64,
}

impl M2dProbeExpectation {
    pub const fn empty() -> Self {
        Self {
            user_cr3: 0,
            master_cr3: 0,
            expected_rip: 0,
            rx_vaddr_start: 0,
            rx_init_end: 0,
            expected_rsp: 0,
            expected_rbx: 0,
            expected_rflags: 0,
            user_stack_bottom: 0,
            user_stack_top: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct M2dTrapReport {
    pub trap_count: u64,
    pub passed: bool,
    pub armed_when_hit: bool,
    pub vector: u64,
    pub error_code: u64,
    pub cs: u64,
    pub ss: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rbx: u64,
    pub rflags: u64,
    pub active_cr3: u64,
    pub on_rsp0: bool,
    pub did_swapgs: u64,
    pub gs_base_in_handler: u64,
    pub abi_aligned: bool,
    pub live_ac_clear: bool,
    pub ud2_bytes: [u8; 2],
    pub ud2_bytes_ok: bool,
}

impl M2dTrapReport {
    pub const fn empty() -> Self {
        Self {
            trap_count: 0,
            passed: false,
            armed_when_hit: false,
            vector: 0,
            error_code: 0,
            cs: 0,
            ss: 0,
            rip: 0,
            rsp: 0,
            rbx: 0,
            rflags: 0,
            active_cr3: 0,
            on_rsp0: false,
            did_swapgs: 0,
            gs_base_in_handler: 0,
            abi_aligned: false,
            live_ac_clear: false,
            ud2_bytes: [0, 0],
            ud2_bytes_ok: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UserRunOutcome {
    pub trampoline_status: u64,
    pub trap_report: M2dTrapReport,
    pub post_cr3: u64,
    pub post_gs_base: u64,
    pub post_kernel_gs_base: u64,
    pub post_cs: u16,
    pub post_ss: u16,
    pub post_rsp: u64,
    pub post_rflags: u64,
    pub on_kernel_caller_stack: bool,
}

static PROBE_ARMED: AtomicBool = AtomicBool::new(false);
static CONTINUATION_ACTIVE: AtomicBool = AtomicBool::new(false);

static mut KERNEL_CONTINUATION: KernelContinuation = KernelContinuation::empty();
static mut PROBE_EXPECTATION: M2dProbeExpectation = M2dProbeExpectation::empty();
static mut TRAP_REPORT: M2dTrapReport = M2dTrapReport::empty();

pub fn continuation_active() -> bool {
    CONTINUATION_ACTIVE.load(Ordering::SeqCst)
}

pub fn probe_is_armed() -> bool {
    PROBE_ARMED.load(Ordering::SeqCst)
}

pub fn take_probe_armed() -> bool {
    PROBE_ARMED.swap(false, Ordering::SeqCst)
}

pub fn expectation() -> M2dProbeExpectation {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROBE_EXPECTATION)) }
}

pub fn record_trap_report(report: M2dTrapReport) {
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(TRAP_REPORT);
        let prev_count = slot.trap_count;
        *slot = report;
        slot.trap_count = prev_count.saturating_add(1);
    }
}

/// Overwrite the interrupted Ring 3 `ExceptionFrame` on `RSP0` with the saved kernel
/// continuation's callee-saved registers and a synthetic same-CPL Ring 0 `iretq` frame.
/// Clears all scratch GPR slots so zero untrusted user register values survive return.
pub fn install_kernel_continuation(frame: &mut ExceptionFrame, status: u64) -> bool {
    if !CONTINUATION_ACTIVE.swap(false, Ordering::SeqCst) {
        return false;
    }
    let cont = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(KERNEL_CONTINUATION)) };
    if cont.rip == 0 || cont.rsp == 0 {
        return false;
    }

    frame.r15 = cont.r15;
    frame.r14 = cont.r14;
    frame.r13 = cont.r13;
    frame.r12 = cont.r12;
    frame.r11 = 0;
    frame.r10 = 0;
    frame.r9 = 0;
    frame.r8 = 0;
    frame.rbp = cont.rbp;
    frame.rdi = 0;
    frame.rsi = 0;
    frame.rdx = 0;
    frame.rcx = 0;
    frame.rbx = cont.rbx;
    frame.rax = status;

    // Synthetic same-CPL Ring 0 IRETQ frame (64-bit IRETQ unconditionally consumes SS:RSP).
    frame.rip = cont.rip;
    frame.cs = SEL_KERNEL_CODE as u64;
    frame.rflags = 0x02; // IF=0, AC=0, TF=0, DF=0, IOPL=0
    frame.rsp = cont.rsp;
    frame.ss = SEL_KERNEL_DATA as u64;
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnterUserError {
    InvalidTaskRegister,
    InvalidRsp0,
    CallerRunningOnRsp0,
    ExpectedSiteNotExecutable,
    UserCr3ActivationFailed,
}

/// Execute the loaded M2-D Ring 3 probe once via `iretq` and return cleanly to Ring 0.
/// Caller MUST have already verified PIC/LAPIC/IDT interrupt safety and MUST destroy
/// `image` on `master_pml4` after this function returns.
pub fn run_m2d_user_probe(
    image: &LoadedUserImage,
    master_pml4: u64,
    runtime_stack: &StackAllocation,
    priv_stacks: &PrivilegeStacks,
) -> Result<UserRunOutcome, EnterUserError> {
    if cpu::read_tr() != SEL_TSS {
        return Err(EnterUserError::InvalidTaskRegister);
    }
    if gdt::tss_rsp0() != priv_stacks.rsp0.top {
        return Err(EnterUserError::InvalidRsp0);
    }
    let caller_rsp = mm::read_rsp();
    if priv_stacks.rsp0.contains_rsp(caller_rsp) || priv_stacks.rsp0.in_guard_page(caller_rsp) {
        return Err(EnterUserError::CallerRunningOnRsp0);
    }

    let entry_seg = image.plan.entry_segment();
    let rx_init_end = entry_seg
        .vaddr
        .checked_add(entry_seg.filesz)
        .ok_or(EnterUserError::ExpectedSiteNotExecutable)?;
    if !entry_seg.perms.is_executable()
        || M2D_EXPECTED_UD2_RIP < entry_seg.vaddr
        || M2D_EXPECTED_UD2_RIP + 2 > rx_init_end
    {
        return Err(EnterUserError::ExpectedSiteNotExecutable);
    }

    let master = master_pml4 & PTE_ADDR_MASK;
    let user_root = image.root_phys & PTE_ADDR_MASK;

    unsafe {
        TRAP_REPORT = M2dTrapReport::empty();
        KERNEL_CONTINUATION = KernelContinuation::empty();
        PROBE_EXPECTATION = M2dProbeExpectation {
            user_cr3: user_root,
            master_cr3: master,
            expected_rip: M2D_EXPECTED_UD2_RIP,
            rx_vaddr_start: entry_seg.vaddr,
            rx_init_end,
            expected_rsp: USER_STACK_TOP,
            expected_rbx: M2D_EXPECTED_STACK_SENTINEL,
            expected_rflags: M2D_EXPECTED_USER_RFLAGS,
            user_stack_bottom: USER_STACK_BOTTOM,
            user_stack_top: USER_STACK_TOP,
        };
    }

    // Switch CR3 to the process PML4 and confirm it is live before entering Ring 3.
    unsafe {
        mm::write_cr3(user_root);
    }
    if (mm::read_cr3() & PTE_ADDR_MASK) != user_root {
        unsafe {
            mm::write_cr3(master);
        }
        return Err(EnterUserError::UserCr3ActivationFailed);
    }

    CONTINUATION_ACTIVE.store(true, Ordering::SeqCst);
    PROBE_ARMED.store(true, Ordering::SeqCst);

    let cont_ptr = core::ptr::addr_of_mut!(KERNEL_CONTINUATION);
    let trampoline_status =
        unsafe { aegis_enter_user_m2d(image.entry, image.user_stack_top, cont_ptr) };

    // Capture post-return Ring 0 state IMMEDIATELY before normalizing GS selector.
    let post_cr3 = mm::read_cr3() & PTE_ADDR_MASK;
    let post_gs_base = cpu::read_gs_base();
    let post_kernel_gs_base = cpu::rdmsr(cpu::MSR_IA32_KERNEL_GS_BASE);
    let post_cs = cpu::read_cs();
    let post_ss = cpu::read_ss();
    let post_rsp = mm::read_rsp();
    let post_rflags = cpu::read_rflags();
    let on_kernel_caller_stack =
        runtime_stack.contains_rsp(post_rsp) && !priv_stacks.rsp0.contains_rsp(post_rsp);

    // Defensive cleanup in case of unexpected path; ensures kernel GS selector=0x10 for regressions.
    PROBE_ARMED.store(false, Ordering::SeqCst);
    CONTINUATION_ACTIVE.store(false, Ordering::SeqCst);
    let per_cpu_addr = unsafe { AEGIS_PER_CPU_ADDR };
    gdt::restore_kernel_gs(per_cpu_addr);

    // Defensive sanity check: IF and AC must remain clear in Ring 0 after continuation resume.
    debug_assert!((post_rflags & (RFLAGS_IF | RFLAGS_AC)) == 0);

    let trap_report = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(TRAP_REPORT)) };
    Ok(UserRunOutcome {
        trampoline_status,
        trap_report,
        post_cr3,
        post_gs_base,
        post_kernel_gs_base,
        post_cs,
        post_ss,
        post_rsp,
        post_rflags,
        on_kernel_caller_stack,
    })
}
