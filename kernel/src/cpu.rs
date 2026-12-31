//! CPUID Feature Detection, SMEP/SMAP Activation, Control Registers & MSRs (M2-B).
//!
//! Checks CPUID max basic leaf before querying leaf 7. Enables SMEP/SMAP and executes
//! CLAC strictly when supported, and keeps CR4.FSGSBASE disabled.

use core::arch::asm;

pub const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

pub const APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;
pub const APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11;

pub const PIC1_DATA_PORT: u16 = 0x0021;
pub const PIC2_DATA_PORT: u16 = 0x00A1;

pub const CR4_FSGSBASE: u64 = 1 << 16;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;
pub const RFLAGS_TF: u64 = 1 << 8;
pub const RFLAGS_IF: u64 = 1 << 9;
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

#[inline]
pub fn read_cs() -> u16 {
    let val: u16;
    unsafe {
        asm!("mov {:x}, cs", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub fn read_ss() -> u16 {
    let val: u16;
    unsafe {
        asm!("mov {:x}, ss", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub unsafe fn outb(port: u16, val: u8) {
    asm!(
        "out dx, al",
        in("dx") port,
        in("al") val,
        options(nomem, nostack, preserves_flags)
    );
}

#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    asm!(
        "in al, dx",
        out("al") val,
        in("dx") port,
        options(nomem, nostack, preserves_flags)
    );
    val
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptSafetyStatus {
    pub pic1_mask: u8,
    pub pic2_mask: u8,
    pub apic_present: bool,
    pub apic_global_enabled: bool,
}

impl InterruptSafetyStatus {
    pub const fn is_safe_for_ring3_if1(&self) -> bool {
        self.pic1_mask == 0xFF && self.pic2_mask == 0xFF && !self.apic_global_enabled
    }
}

/// Mask both legacy 8259 PICs using x86 byte I/O (verifying read-back == 0xFF) and
/// hardware-disable the Local APIC via IA32_APIC_BASE when present so no PIC, LAPIC, or
/// IOAPIC interrupt can reach an external vector while CPL=3 executes with RFLAGS.IF = 1.
pub fn mask_external_interrupts_for_ring3() -> InterruptSafetyStatus {
    let (max_leaf, _, _, _) = cpuid(0, 0);
    let apic_present = if max_leaf >= 1 {
        let (_, _, _, edx) = cpuid(1, 0);
        ((edx >> 9) & 1) != 0
    } else {
        false
    };

    unsafe {
        outb(PIC1_DATA_PORT, 0xFF);
        outb(PIC2_DATA_PORT, 0xFF);
    }
    let pic1_mask = unsafe { inb(PIC1_DATA_PORT) };
    let pic2_mask = unsafe { inb(PIC2_DATA_PORT) };

    let apic_global_enabled = if apic_present {
        let cur = rdmsr(MSR_IA32_APIC_BASE);
        let disabled = cur & !(APIC_BASE_GLOBAL_ENABLE | APIC_BASE_X2APIC_ENABLE);
        unsafe {
            wrmsr(MSR_IA32_APIC_BASE, disabled);
        }
        (rdmsr(MSR_IA32_APIC_BASE) & APIC_BASE_GLOBAL_ENABLE) != 0
    } else {
        false
    };

    InterruptSafetyStatus {
        pic1_mask,
        pic2_mask,
        apic_present,
        apic_global_enabled,
    }
}
