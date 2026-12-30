//! CPUID Feature Detection, SMEP/SMAP Activation, Control Registers & MSRs (M2-B).
//!
//! Checks CPUID max basic leaf before querying leaf 7. Enables SMEP/SMAP and executes
//! CLAC strictly when supported, and keeps CR4.FSGSBASE disabled.

use core::arch::asm;

pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

pub const CR4_FSGSBASE: u64 = 1 << 16;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;
pub const RFLAGS_TF: u64 = 1 << 8;
pub const RFLAGS_AC: u64 = 1 << 18;

/// Read by `kernel/src/exceptions.S` to execute `clac` strictly when SMAP is active.
#[no_mangle]
pub static mut AEGIS_SMAP_ENABLED: u64 = 0;

#[inline]
pub fn smap_enabled() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(AEGIS_SMAP_ENABLED)) != 0 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSecurityFeatures {
    pub max_basic_leaf: u32,
    pub smep_supported: bool,
    pub smap_supported: bool,
    pub smep_enabled: bool,
    pub smap_enabled: bool,
    pub fsgsbase_enabled: bool,
}

#[inline]
fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    unsafe {
        // rbx is reserved by LLVM; preserve it manually across cpuid
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            ebx_out = out(reg) ebx,
            inout("ecx") subleaf => ecx,
            lateout("edx") edx,
            options(nomem, preserves_flags)
        );
    }
    (eax, ebx, ecx, edx)
}

#[inline]
pub fn read_cr4() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr4", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub unsafe fn write_cr4(val: u64) {
    asm!("mov cr4, {}", in(reg) val, options(nostack, preserves_flags));
}

#[inline]
pub fn read_cr2() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr2", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub fn read_rflags() -> u64 {
    let val: u64;
    unsafe {
        asm!("pushfq; pop {}", out(reg) val, options(preserves_flags));
    }
    val
}

#[inline]
pub fn read_tr() -> u16 {
    let val: u16;
    unsafe {
        asm!("str {:x}", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

#[inline]
pub unsafe fn wrmsr(msr: u32, val: u64) {
    let low = val as u32;
    let high = (val >> 32) as u32;
    asm!(
        "wrmsr",
        in("ecx") msr,
        in("eax") low,
        in("edx") high,
        options(nostack, preserves_flags)
    );
}

#[inline]
pub fn read_gs_base() -> u64 {
    rdmsr(MSR_IA32_GS_BASE)
}

/// Detect leaf-7 SMEP/SMAP after checking max basic CPUID leaf; enable what is supported
/// and explicitly keep CR4.FSGSBASE cleared (`0`).
pub fn init_security_features() -> CpuSecurityFeatures {
    let (max_leaf, _, _, _) = cpuid(0, 0);
    let (smep_supported, smap_supported) = if max_leaf >= 7 {
        let (_, ebx, _, _) = cpuid(7, 0);
        (((ebx >> 7) & 1) != 0, ((ebx >> 20) & 1) != 0)
    } else {
        (false, false)
    };

    let mut cr4 = read_cr4();
    cr4 &= !CR4_FSGSBASE;
    if smep_supported {
        cr4 |= CR4_SMEP;
    }
    if smap_supported {
        cr4 |= CR4_SMAP;
    }
    unsafe {
        write_cr4(cr4);
        if smap_supported {
            AEGIS_SMAP_ENABLED = 1;
            asm!("clac", options(nomem, nostack));
        } else {
            AEGIS_SMAP_ENABLED = 0;
        }
    }

    let final_cr4 = read_cr4();
    CpuSecurityFeatures {
        max_basic_leaf: max_leaf,
        smep_supported,
        smap_supported,
        smep_enabled: (final_cr4 & CR4_SMEP) != 0,
        smap_enabled: (final_cr4 & CR4_SMAP) != 0,
        fsgsbase_enabled: (final_cr4 & CR4_FSGSBASE) != 0,
    }
}
