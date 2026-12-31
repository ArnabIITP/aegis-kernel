//! x86_64 Privilege Descriptors, 64-bit TSS, Normalized ExceptionFrame & PerCpuData (M2-B).
//!
//! Strictly implements M2_SPEC v0.2.2 Section 4:
//! - GDT selectors: 0x00 Null, 0x08 KCode (DPL=0), 0x10 KData (DPL=0),
//!   0x18 UData (DPL=3, RPL3=0x1B), 0x20 UCode64 (DPL=3, RPL3=0x23), 0x28..0x37 64-bit TSS.
//! - 104-byte packed `Tss64` with unaligned-safe accessors (`read_unaligned`/`write_unaligned`).
//! - Exact 23-word (184-byte) `ExceptionFrame` normalized across error-code and synthetic-zero vectors.

pub const SEL_NULL: u16 = 0x00;
pub const SEL_KERNEL_CODE: u16 = 0x08;
pub const SEL_KERNEL_DATA: u16 = 0x10;
pub const SEL_USER_DATA_BASE: u16 = 0x18;
pub const SEL_USER_DATA: u16 = 0x18 | 3; // 0x1B
pub const SEL_USER_CODE_BASE: u16 = 0x20;
pub const SEL_USER_CODE: u16 = 0x20 | 3; // 0x23
pub const SEL_TSS: u16 = 0x28;

// IST slot numbers (1..=5) matching M2_SPEC v0.2.2 Section 4.1
pub const IST_DF: u8 = 1;  // Vector 8  (#DF)
pub const IST_NMI: u8 = 2; // Vector 2  (NMI)
pub const IST_MC: u8 = 3;  // Vector 18 (#MC)
pub const IST_DB: u8 = 4;  // Vector 1  (#DB)
pub const IST_GP: u8 = 5;  // Vector 13 (#GP)

pub const GDT_KERNEL_CODE_DESC: u64 = 0x0020_9A00_0000_0000;
pub const GDT_KERNEL_DATA_DESC: u64 = 0x0000_9200_0000_0000;
pub const GDT_USER_DATA_DESC: u64 = 0x0000_F200_0000_0000;
pub const GDT_USER_CODE_DESC: u64 = 0x0020_FA00_0000_0000;

/// 64-bit x86_64 Task State Segment (exact 104-byte architectural layout).
/// All field accesses use unaligned pointer reads/writes to avoid packed-reference UB.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Tss64 {
    pub reserved0: u32,
    pub rsp: [u64; 3],
    pub reserved1: u64,
    pub ist: [u64; 7],
    pub reserved2: u64,
    pub reserved3: u16,
    pub iomap_base: u16,
}

impl Default for Tss64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Tss64 {
    pub const SIZE: usize = 104;

    pub const fn new() -> Self {
        Self {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: Self::SIZE as u16,
        }
    }

    pub fn set_rsp0(&mut self, rsp0: u64) {
        unsafe {
            let base = core::ptr::addr_of_mut!(self.rsp) as *mut u64;
            core::ptr::write_unaligned(base, rsp0);
        }
    }

    pub fn rsp0(&self) -> u64 {
        unsafe {
            let base = core::ptr::addr_of!(self.rsp) as *const u64;
            core::ptr::read_unaligned(base)
        }
    }

    /// Set 1-based IST stack top (`index` in `1..=7`).
    pub fn set_ist(&mut self, index: u8, stack_top: u64) -> bool {
        if !(1..=7).contains(&index) {
            return false;
        }
        unsafe {
            let base = core::ptr::addr_of_mut!(self.ist) as *mut u64;
            core::ptr::write_unaligned(base.add((index - 1) as usize), stack_top);
        }
        true
    }

    /// Read 1-based IST stack top (`index` in `1..=7`).
    pub fn ist(&self, index: u8) -> Option<u64> {
        if !(1..=7).contains(&index) {
            return None;
        }
        let val = unsafe {
            let base = core::ptr::addr_of!(self.ist) as *const u64;
            core::ptr::read_unaligned(base.add((index - 1) as usize))
        };
        Some(val)
    }

    pub fn iomap_base(&self) -> u16 {
        unsafe { core::ptr::read_unaligned(core::ptr::addr_of!(self.iomap_base)) }
    }
}

/// Encode a 16-byte 64-bit Available TSS System Segment Descriptor (`type = 0x9`, `P = 1`, `DPL = 0`).
pub const fn encode_tss_descriptor(tss_base: u64, tss_limit: u32) -> (u64, u64) {
    let limit_low = (tss_limit as u64) & 0xFFFF;
    let limit_high = ((tss_limit as u64) >> 16) & 0xF;
    let base_low = tss_base & 0xFFFF;
    let base_mid1 = (tss_base >> 16) & 0xFF;
    let base_mid2 = (tss_base >> 24) & 0xFF;
    let base_high = tss_base >> 32;

    let access = 0x89u64; // Present (1) | DPL (00) | System (0) | 64-bit Available TSS (1001)
    let low = limit_low
        | (base_low << 16)
        | (base_mid1 << 32)
        | (access << 40)
        | (limit_high << 48)
        | (base_mid2 << 56);
    let high = base_high & 0xFFFF_FFFF;
    (low, high)
}

/// Decode `(base, limit, access)` from a 16-byte 64-bit TSS descriptor for verification tests.
pub const fn decode_tss_descriptor(low: u64, high: u64) -> (u64, u32, u8) {
    let limit = ((low & 0xFFFF) | (((low >> 48) & 0xF) << 16)) as u32;
    let base = ((low >> 16) & 0xFFFF)
        | (((low >> 32) & 0xFF) << 16)
        | (((low >> 56) & 0xFF) << 24)
        | ((high & 0xFFFF_FFFF) << 32);
    let access = ((low >> 40) & 0xFF) as u8;
    (base, limit, access)
}

/// 7-qword (56-byte) runtime GDT matching M2_SPEC v0.2.2 Section 4.1.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Gdt64 {
    pub entries: [u64; 7],
}

impl Default for Gdt64 {
    fn default() -> Self {
        Self::new_without_tss()
    }
}

impl Gdt64 {
    pub const LIMIT: u16 = (core::mem::size_of::<Self>() - 1) as u16; // 55

    pub const fn new_without_tss() -> Self {
        Self {
            entries: [
                0,                    // 0x00: Null
                GDT_KERNEL_CODE_DESC, // 0x08: Kernel Code 64-bit
                GDT_KERNEL_DATA_DESC, // 0x10: Kernel Data
                GDT_USER_DATA_DESC,   // 0x18: User Data (0x1B with RPL=3)
                GDT_USER_CODE_DESC,   // 0x20: User Code 64-bit (0x23 with RPL=3)
                0,                    // 0x28: TSS low
                0,                    // 0x30: TSS high
            ],
        }
    }

    pub fn install_tss(&mut self, tss_base: u64) {
        let limit = (core::mem::size_of::<Tss64>() - 1) as u32; // 103
        let (low, high) = encode_tss_descriptor(tss_base, limit);
        self.entries[5] = low;
        self.entries[6] = high;
    }
}

/// Per-CPU Ring 0 anchor referenced via `IA32_GS_BASE` (M2_SPEC v0.2.2 Section 5).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerCpuData {
    pub kernel_syscall_rsp: u64, // offset +0
    pub user_rsp_scratch: u64,   // offset +8
    pub current_pid: u64,        // offset +16
    pub self_addr: u64,          // offset +24
}

impl Default for PerCpuData {
    fn default() -> Self {
        Self::new()
    }
}

impl PerCpuData {
    pub const fn new() -> Self {
        Self {
            kernel_syscall_rsp: 0,
            user_rsp_scratch: 0,
            current_pid: 0,
            self_addr: 0,
        }
    }
}

/// Normalized 23-word (184-byte) x86_64 exception frame (M2_SPEC v0.2.2 Section 4.3).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExceptionFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub did_swapgs: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}


/// Explicit return disposition from `rust_exception_dispatch` (M2-D Section 7).
/// Checked by the assembly exception epilogue BEFORE inspecting `did_swapgs` or popping GPRs,
/// so terminal Ring 3 containment never executes `swapgs` back to user state.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExceptionDisposition {
    IretToInterruptedContext = 0,
    ResumeKernelAfterUserTermination = 1,
}


/// `IA32_STAR` selector encoding (M2_SPEC v0.2.2 Section 5):
/// - `SYSCALL` (bits 47:32 = 0x0008): CS = 0x08 (`SEL_KERNEL_CODE`), SS = 0x10 (`SEL_KERNEL_DATA`).
/// - `SYSRETQ` (bits 63:48 = 0x0010): SS = (0x10 + 8) | 3 = 0x1B (`SEL_USER_DATA`),
///                                    CS = (0x10 + 16) | 3 = 0x23 (`SEL_USER_CODE`).
pub const SYSCALL_STAR_VALUE: u64 = (0x0010u64 << 48) | ((SEL_KERNEL_CODE as u64) << 32);

/// `IA32_FMASK` mask cleared atomically on `SYSCALL` entry:
/// `TF (bit 8) | IF (bit 9) | DF (bit 10) | IOPL (bits 13:12) | NT (bit 14) | AC (bit 18)`.
pub const SYSCALL_FMASK_VALUE: u64 = 0x0004_7700;

/// Bits preserved from user `R11` on `SYSRETQ`: CF(0), PF(2), AF(4), ZF(6), SF(7), DF(10), OF(11).
pub const SYSRET_RFLAGS_PRESERVE_MASK: u64 = 0x0CD5;

/// Bits forced on `SYSRETQ`: reserved bit 1 (`0x002`) and `IF` bit 9 (`0x200`).
pub const SYSRET_RFLAGS_FORCE_MASK: u64 = 0x0202;

/// Sanitize saved Ring 3 `RFLAGS` (`frame.r11`) prior to `SYSRETQ` (M2_SPEC v0.2.2 Section 5.1):
/// preserves arithmetic flags and user `DF`, enforces `IF=1` and reserved bit 1,
/// and strips `TF`, `IOPL`, `NT`, `RF`, `VM`, `AC`, `VIF`, `VIP`, `ID`, and upper reserved bits.
pub const fn sanitize_sysret_rflags(raw: u64) -> u64 {
    (raw & SYSRET_RFLAGS_PRESERVE_MASK) | SYSRET_RFLAGS_FORCE_MASK
}

/// 16-word (128-byte, 16-byte aligned) `SYSCALL` register frame saved on the dedicated
/// guard-paged kernel syscall stack (Slot 7) by `kernel/src/syscall.S`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallFrame {
    pub r15: u64,      // +0
    pub r14: u64,      // +8
    pub r13: u64,      // +16
    pub r12: u64,      // +24
    pub rbp: u64,      // +32
    pub rbx: u64,      // +40
    pub r9: u64,       // +48  (arg 5)
    pub r8: u64,       // +56  (arg 4)
    pub r10: u64,      // +64  (arg 3)
    pub rdx: u64,      // +72  (arg 2)
    pub rsi: u64,      // +80  (arg 1)
    pub rdi: u64,      // +88  (arg 0)
    pub rax: u64,      // +96  (syscall ID on entry / signed return value on exit)
    pub user_rsp: u64, // +104 (saved untrusted user RSP from PerCpuData.user_rsp_scratch)
    pub rcx: u64,      // +112 (user RIP saved by CPU on SYSCALL)
    pub r11: u64,      // +120 (user RFLAGS saved by CPU on SYSCALL)
}

impl SyscallFrame {
    pub const fn zeroed() -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            rbp: 0,
            rbx: 0,
            r9: 0,
            r8: 0,
            r10: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rax: 0,
            user_rsp: 0,
            rcx: 0,
            r11: 0,
        }
    }
}

/// Explicit return disposition from `rust_syscall_dispatch` (M2-E Section 5.1).
/// Checked by `kernel/src/syscall.S` BEFORE touching saved registers or executing `swapgs`/`sysretq`.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallDisposition {
    SysretToUser = 0,
    ResumeKernelAfterUserExit = 1,
}

/// Architectural x86_64 exceptions that push a hardware error code.
pub const fn vector_has_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn verify_tss64_size_unaligned_access_and_descriptor_encoding() {
        assert_eq!(size_of::<Tss64>(), 104);
        assert_eq!(size_of::<Gdt64>(), 56);
        assert_eq!(Gdt64::LIMIT, 55);
        assert_eq!(SEL_USER_DATA, 0x1B);
        assert_eq!(SEL_USER_CODE, 0x23);
        assert_eq!(SEL_TSS, 0x28);

        let mut tss = Tss64::new();
        assert_eq!(tss.iomap_base(), 104);
        tss.set_rsp0(0xFFFF_A000_0003_7000);
        assert_eq!(tss.rsp0(), 0xFFFF_A000_0003_7000);

        for idx in 1..=5u8 {
            let top = 0xFFFF_A000_0000_5000 + (idx as u64) * 0x5000;
            assert!(tss.set_ist(idx, top));
            assert_eq!(tss.ist(idx), Some(top));
        }
        assert!(!tss.set_ist(0, 0));
        assert!(!tss.set_ist(8, 0));
        assert_eq!(tss.ist(0), None);

        let mut gdt = Gdt64::new_without_tss();
        let fake_tss_addr = 0xFFFF_FFFF_8012_3458u64;
        gdt.install_tss(fake_tss_addr);
        let (decoded_base, decoded_limit, access) =
            decode_tss_descriptor(gdt.entries[5], gdt.entries[6]);
        assert_eq!(decoded_base, fake_tss_addr);
        assert_eq!(decoded_limit, 103);
        assert_eq!(access, 0x89);
    }

    #[test]
    fn verify_exception_frame_23_words_and_per_cpu_offsets() {
        assert_eq!(size_of::<ExceptionFrame>(), 23 * 8);
        assert_eq!(offset_of!(ExceptionFrame, r15), 0);
        assert_eq!(offset_of!(ExceptionFrame, rax), 14 * 8);
        assert_eq!(offset_of!(ExceptionFrame, did_swapgs), 15 * 8);
        assert_eq!(offset_of!(ExceptionFrame, vector), 16 * 8);
        assert_eq!(offset_of!(ExceptionFrame, error_code), 17 * 8);
        assert_eq!(offset_of!(ExceptionFrame, rip), 18 * 8);
        assert_eq!(offset_of!(ExceptionFrame, cs), 19 * 8);
        assert_eq!(offset_of!(ExceptionFrame, rflags), 20 * 8);
        assert_eq!(offset_of!(ExceptionFrame, rsp), 21 * 8);
        assert_eq!(offset_of!(ExceptionFrame, ss), 22 * 8);

        assert_eq!(offset_of!(PerCpuData, kernel_syscall_rsp), 0);
        assert_eq!(offset_of!(PerCpuData, user_rsp_scratch), 8);
        assert_eq!(offset_of!(PerCpuData, current_pid), 16);
        assert_eq!(offset_of!(PerCpuData, self_addr), 24);

        assert!(vector_has_error_code(8));
        assert!(vector_has_error_code(13));
        assert!(vector_has_error_code(14));
        assert!(!vector_has_error_code(1));
        assert!(!vector_has_error_code(2));
        assert!(!vector_has_error_code(3));
        assert_eq!(ExceptionDisposition::IretToInterruptedContext as u64, 0);
        assert_eq!(ExceptionDisposition::ResumeKernelAfterUserTermination as u64, 1);
    }

    #[test]
    fn m2e01_verify_syscall_frame_msrs_and_rflags_sanitization() {
        assert_eq!(size_of::<SyscallFrame>(), 16 * 8);
        assert_eq!(size_of::<SyscallFrame>() % 16, 0);
        assert_eq!(offset_of!(SyscallFrame, r15), 0);
        assert_eq!(offset_of!(SyscallFrame, rbx), 5 * 8);
        assert_eq!(offset_of!(SyscallFrame, r9), 6 * 8);
        assert_eq!(offset_of!(SyscallFrame, rdi), 11 * 8);
        assert_eq!(offset_of!(SyscallFrame, rax), 12 * 8);
        assert_eq!(offset_of!(SyscallFrame, user_rsp), 13 * 8);
        assert_eq!(offset_of!(SyscallFrame, rcx), 14 * 8);
        assert_eq!(offset_of!(SyscallFrame, r11), 15 * 8);

        assert_eq!(SyscallDisposition::SysretToUser as u64, 0);
        assert_eq!(SyscallDisposition::ResumeKernelAfterUserExit as u64, 1);

        // Verify IA32_STAR yields exact GDT selectors for SYSCALL and 64-bit SYSRETQ.
        assert_eq!(SYSCALL_STAR_VALUE, 0x0010_0008_0000_0000);
        let syscall_base = ((SYSCALL_STAR_VALUE >> 32) & 0xFFFF) as u16;
        let sysret_base = ((SYSCALL_STAR_VALUE >> 48) & 0xFFFF) as u16;
        assert_eq!(syscall_base, SEL_KERNEL_CODE);
        assert_eq!(syscall_base + 8, SEL_KERNEL_DATA);
        assert_eq!((sysret_base + 8) | 3, SEL_USER_DATA);
        assert_eq!((sysret_base + 16) | 3, SEL_USER_CODE);

        // Verify IA32_FMASK clears TF | IF | DF | IOPL | NT | AC.
        let expected_fmask =
            (1u64 << 8) | (1u64 << 9) | (1u64 << 10) | (3u64 << 12) | (1u64 << 14) | (1u64 << 18);
        assert_eq!(SYSCALL_FMASK_VALUE, expected_fmask);
        assert_eq!(SYSCALL_FMASK_VALUE, 0x0004_7700);

        // Verify RFLAGS sanitization strips privileged/trap/AC/VM/RF/upper bits and enforces IF=1.
        let hostile = u64::MAX;
        let sanitized = sanitize_sysret_rflags(hostile);
        assert_eq!(sanitized, 0x0ED7);
        assert_ne!(sanitized & (1 << 1), 0); // reserved bit 1
        assert_ne!(sanitized & (1 << 9), 0); // IF forced on
        assert_eq!(sanitized & (1 << 8), 0); // TF stripped
        assert_eq!(sanitized & (3 << 12), 0); // IOPL stripped
        assert_eq!(sanitized & (1 << 14), 0); // NT stripped
        assert_eq!(sanitized & (1 << 16), 0); // RF stripped
        assert_eq!(sanitized & (1 << 17), 0); // VM stripped
        assert_eq!(sanitized & (1 << 18), 0); // AC stripped

        // Zero input still gets mandatory IF=1 + reserved bit 1 (0x202).
        assert_eq!(sanitize_sysret_rflags(0), 0x0202);
        // Arithmetic flags preserved.
        let arith = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11);
        assert_eq!(sanitize_sysret_rflags(arith), arith | 0x0202);
    }
}
