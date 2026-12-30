//! Canonical x86_64 virtual and physical address-space layout constants (M2_SPEC v0.2.2).

pub const PAGE_SIZE: u64 = 4096;
pub const HUGE_PAGE_SIZE: u64 = 2 * 1024 * 1024; // 2 MiB

// --- Ring 3 User Virtual Space Constants ---
pub const USER_NULL_GUARD_END: u64 = 0x0000_0000_0040_0000;
pub const USER_MIN_ADDR: u64 = 0x0000_0000_0040_0000;
pub const USER_ELF_MAX_ADDR: u64 = 0x0000_3FFF_FFFF_FFFF;
/// Reserved, intentionally unmapped range between fixed ELF and initial stack regions.
pub const USER_RESERVED_GAP_START: u64 = 0x0000_4000_0000_0000;
pub const USER_RESERVED_GAP_END: u64 = 0x0000_7FFF_BFFE_EFFF;
/// Maximum single copy_from_user/copy_to_user operation (M2_SPEC v0.2.2 §5.2).
pub const MAX_USER_COPY: usize = 4096;
pub const USER_STACK_GUARD_BASE: u64 = 0x0000_7FFF_BFFE_F000;
pub const USER_STACK_BOTTOM: u64 = 0x0000_7FFF_BFFF_0000;
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_C000_0000;
pub const USER_MAX_ADDR: u64 = 0x0000_7FFF_FFFF_EFFF;

// --- Ring 0 Higher-Half Virtual Space Constants ---
/// Higher-Half Direct Map (PML4[256..319] = 64 * 512 GiB = 32 TiB).
pub const PHYS_MAP_BASE: u64 = 0xFFFF_8000_0000_0000;
pub const PHYS_MAP_PML4_START: usize = 256;
pub const PHYS_MAP_PML4_END: usize = 320; // exclusive
/// Maximum physical address representable in the 32 TiB HHDM window.
pub const PHYS_MAP_MAX_PHYS: u64 = 32 * 1024 * 1024 * 1024 * 1024; // 0x0000_2000_0000_0000

/// Guard-paged kernel & IST stacks region (PML4[320]).
pub const KERNEL_STACK_BASE: u64 = 0xFFFF_A000_0000_0000;
pub const KERNEL_STACK_PML4_INDEX: usize = 320;
pub const KERNEL_STACK_GUARD_SIZE: u64 = PAGE_SIZE;
pub const KERNEL_STACK_SIZE: u64 = 16 * 1024; // 16 KiB usable stack per allocation
pub const KERNEL_STACK_STRIDE: u64 = KERNEL_STACK_GUARD_SIZE + KERNEL_STACK_SIZE;

/// Kernel higher-half image base (PML4[511], PDPT[510]).
pub const KERNEL_VIRT_OFFSET: u64 = 0xFFFF_FFFF_8000_0000;
pub const KERNEL_PHYS_BASE: u64 = 0x0000_0000_0010_0000;

/// Describes a guard-paged kernel stack allocation:
///   [guard_base, usable_bottom)  -> unmapped 4 KiB guard page
///   [usable_bottom, top)         -> mapped R+W+NX stack bytes (valid RSP in [usable_bottom, top])
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackAllocation {
    pub guard_base: u64,
    pub usable_bottom: u64,
    pub top: u64,
}

impl StackAllocation {
    pub const fn new(guard_base: u64, usable_size: u64) -> Self {
        let usable_bottom = guard_base + KERNEL_STACK_GUARD_SIZE;
        Self {
            guard_base,
            usable_bottom,
            top: usable_bottom + usable_size,
        }
    }

    pub const fn contains_rsp(&self, rsp: u64) -> bool {
        rsp >= self.usable_bottom && rsp <= self.top
    }

    pub const fn in_guard_page(&self, addr: u64) -> bool {
        addr >= self.guard_base && addr < self.usable_bottom
    }
}

/// Convert a physical address to its HHDM virtual address if within the 32 TiB window.
pub const fn phys_to_hhdm(phys: u64) -> Option<u64> {
    if phys < PHYS_MAP_MAX_PHYS {
        Some(PHYS_MAP_BASE + phys)
    } else {
        None
    }
}

pub const fn align_down_4k(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

pub const fn align_up_4k(addr: u64) -> Option<u64> {
    match addr.checked_add(PAGE_SIZE - 1) {
        Some(v) => Some(v & !(PAGE_SIZE - 1)),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_pml4_indices_and_stack_bounds() {
        assert_eq!(((PHYS_MAP_BASE >> 39) & 0x1FF) as usize, PHYS_MAP_PML4_START);
        assert_eq!(((KERNEL_STACK_BASE >> 39) & 0x1FF) as usize, KERNEL_STACK_PML4_INDEX);
        assert_eq!(((KERNEL_VIRT_OFFSET >> 39) & 0x1FF) as usize, 511);
        assert_eq!(((KERNEL_VIRT_OFFSET >> 30) & 0x1FF) as usize, 510);

        // KERNEL_STACK_BASE is numerically below KERNEL_VIRT_OFFSET (v0.2.2 check)
        const { assert!(KERNEL_STACK_BASE < KERNEL_VIRT_OFFSET) };

        let stk = StackAllocation::new(KERNEL_STACK_BASE, KERNEL_STACK_SIZE);
        assert!(!stk.contains_rsp(stk.guard_base));
        assert!(!stk.contains_rsp(stk.usable_bottom - 1));
        assert!(stk.in_guard_page(stk.guard_base));
        assert!(stk.contains_rsp(stk.usable_bottom));
        assert!(stk.contains_rsp(stk.top));
        assert!(!stk.contains_rsp(stk.top + 8));

        assert_eq!(phys_to_hhdm(0), Some(PHYS_MAP_BASE));
        assert_eq!(phys_to_hhdm(PHYS_MAP_MAX_PHYS), None);
    }
}
