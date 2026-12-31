//! Runtime Higher-Half GDT, 64-bit TSS (`IST1..IST5`, `RSP0`), and Kernel `GS_BASE` (M2-B).

use crate::cpu::{wrmsr, MSR_IA32_FS_BASE, MSR_IA32_GS_BASE, MSR_IA32_KERNEL_GS_BASE};
use aegis_abi::layout::StackAllocation;
use aegis_core::arch_desc::{
    Gdt64, PerCpuData, Tss64, IST_DB, IST_DF, IST_GP, IST_MC, IST_NMI, SEL_KERNEL_CODE,
    SEL_KERNEL_DATA, SEL_TSS,
};
use core::arch::asm;

static mut RUNTIME_GDT: Gdt64 = Gdt64::new_without_tss();
static mut RUNTIME_TSS: Tss64 = Tss64::new();

#[no_mangle]
pub static mut AEGIS_PER_CPU: PerCpuData = PerCpuData::new();

/// Exported canonical address of `AEGIS_PER_CPU` for paranoid `IA32_GS_BASE` checks in `exceptions.S`.
#[no_mangle]
pub static mut AEGIS_PER_CPU_ADDR: u64 = 0;

#[repr(C, packed)]
struct GdtPointer {
    limit: u16,
    base: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PrivilegeStacks {
    pub boot_slot0: StackAllocation,
    pub ist_df: StackAllocation,
    pub ist_nmi: StackAllocation,
    pub ist_mc: StackAllocation,
    pub ist_db: StackAllocation,
    pub ist_gp: StackAllocation,
    pub rsp0: StackAllocation,
}

impl PrivilegeStacks {
    pub fn as_array(&self) -> [StackAllocation; 7] {
        [
            self.boot_slot0,
            self.ist_df,
            self.ist_nmi,
            self.ist_mc,
            self.ist_db,
            self.ist_gp,
            self.rsp0,
        ]
    }
}

/// Initialize higher-half GDT (`0x00..0x28`), populate 64-bit TSS (`RSP0` + `IST1..IST5`),
/// load GDTR + segment registers + TR (`ltr 0x28`), and program `IA32_GS_BASE = &AEGIS_PER_CPU`.
pub fn init(stacks: &PrivilegeStacks) -> (u64, u64) {
    unsafe {
        let tss = &mut *core::ptr::addr_of_mut!(RUNTIME_TSS);
        *tss = Tss64::new();
        tss.set_rsp0(stacks.rsp0.top);
        assert!(tss.set_ist(IST_DF, stacks.ist_df.top));
        assert!(tss.set_ist(IST_NMI, stacks.ist_nmi.top));
        assert!(tss.set_ist(IST_MC, stacks.ist_mc.top));
        assert!(tss.set_ist(IST_DB, stacks.ist_db.top));
        assert!(tss.set_ist(IST_GP, stacks.ist_gp.top));

        let tss_addr = (tss as *const Tss64) as u64;
        let gdt = &mut *core::ptr::addr_of_mut!(RUNTIME_GDT);
        *gdt = Gdt64::new_without_tss();
        gdt.install_tss(tss_addr);

        let gdt_addr = (gdt as *const Gdt64) as u64;
        let ptr = GdtPointer {
            limit: Gdt64::LIMIT,
            base: gdt_addr,
        };

        // Load higher-half GDT, reload CS via retfq, reload data segments, then load TR (0x28).
        asm!(
            "lgdt [{ptr}]",
            "push {kcode}",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, {kdata:x}",
            "mov ds, ax",
            "mov es, ax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ss, ax",
            "mov ax, {tss_sel:x}",
            "ltr ax",
            ptr = in(reg) &ptr,
            kcode = const SEL_KERNEL_CODE as u64,
            kdata = in(reg) SEL_KERNEL_DATA,
            tss_sel = in(reg) SEL_TSS,
            out("rax") _,
            options(preserves_flags)
        );

        // Program GS_BASE AFTER `mov gs, ax` (which clears IA32_GS_BASE on x86_64).
        let per_cpu = &mut *core::ptr::addr_of_mut!(AEGIS_PER_CPU);
        let per_cpu_addr = (per_cpu as *const PerCpuData) as u64;
        per_cpu.kernel_syscall_rsp = stacks.rsp0.top;
        per_cpu.user_rsp_scratch = 0;
        per_cpu.current_pid = 0;
        per_cpu.self_addr = per_cpu_addr;
        AEGIS_PER_CPU_ADDR = per_cpu_addr;

        wrmsr(MSR_IA32_GS_BASE, per_cpu_addr);
        wrmsr(MSR_IA32_KERNEL_GS_BASE, 0);

        (gdt_addr, per_cpu_addr)
    }
}

/// Read the active TSS.RSP0 stack top using unaligned-safe access.
pub fn tss_rsp0() -> u64 {
    unsafe { (*core::ptr::addr_of!(RUNTIME_TSS)).rsp0() }
}

/// Restore Ring 0 GS selector (0x10) and kernel GS/FS MSR invariants after terminal Ring 3 return.
pub fn restore_kernel_gs(per_cpu_addr: u64) {
    unsafe {
        asm!(
            "mov ax, {kdata:x}",
            "mov gs, ax",
            kdata = in(reg) SEL_KERNEL_DATA,
            out("rax") _,
            options(nostack, preserves_flags)
        );
        wrmsr(MSR_IA32_FS_BASE, 0);
        wrmsr(MSR_IA32_GS_BASE, per_cpu_addr);
        wrmsr(MSR_IA32_KERNEL_GS_BASE, 0);
    }
}
