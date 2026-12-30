//! Physical Memory Reservation Engine & Bitmap Frame Allocators (M1 + M2-A).
//!
//! M2-A adds:
//! - `PhysRange` + `ReservationPlanner` subtracting low 1 MiB, kernel image, Multiboot2 info,
//!   boot modules, page tables, stacks, and non-type-1 regions from Multiboot2 available RAM.
//! - Explicit clamping at `PHYS_MAP_MAX_PHYS` (32 TiB HHDM window).
//! - Default-deny `PhysFrameAllocator` (all frames start RESERVED; only post-subtraction usable
//!   frames are marked FREE) guaranteeing reserved frames can never be allocated.
//! - Non-elidable volatile frame scrubbing helper (`scrub_slice_volatile`).

use aegis_abi::layout::{align_down_4k, align_up_4k, PAGE_SIZE, PHYS_MAP_MAX_PHYS};

pub const FRAME_SIZE: usize = 4096;
pub const MAX_FRAMES: usize = 1024; // M1 legacy test pool size

/// M2-A managed physical frame ceiling: 256 MiB = 65,536 4 KiB frames (8 KiB bitmap).
pub const MAX_MANAGED_FRAMES: usize = 65_536;
pub const MAX_MANAGED_PHYS: u64 = (MAX_MANAGED_FRAMES as u64) * PAGE_SIZE;
pub const MAX_USABLE_RANGES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysFrame {
    pub addr: u64,
    pub index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryError {
    OutOfMemory,
    OutOfRange,
    UnalignedAddress,
    DoubleFree,
    RangeTableFull,
    ReservedFrame,
    FrameNotAllocated,
    FrameAlreadyUserMapped,
    FrameNotUserMapped,
    FrameStillUserMapped,
    FrameNotUserEligible,
}

/// Half-open physical address interval `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysRange {
    pub start: u64,
    pub end: u64,
}

impl PhysRange {
    pub const fn empty() -> Self {
        Self { start: 0, end: 0 }
    }

    pub const fn new(start: u64, end: u64) -> Self {
        if end > start {
            Self { start, end }
        } else {
            Self::empty()
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub const fn overlaps(&self, other: PhysRange) -> bool {
        !self.is_empty() && !other.is_empty() && self.start < other.end && other.start < self.end
    }
}

/// Normalizes usable Multiboot2 RAM regions, clamps at 32 TiB HHDM ceiling,
/// and subtracts every mandatory reserved physical interval.
pub struct ReservationPlanner {
    usable: [PhysRange; MAX_USABLE_RANGES],
    count: usize,
    pub clamped_above_32tib: bool,
    pub max_phys_end: u64,
}

impl Default for ReservationPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl ReservationPlanner {
    pub const fn new() -> Self {
        Self {
            usable: [PhysRange::empty(); MAX_USABLE_RANGES],
            count: 0,
            clamped_above_32tib: false,
            max_phys_end: 0,
        }
    }

    pub fn usable_ranges(&self) -> &[PhysRange] {
        &self.usable[..self.count]
    }

    /// Add a Multiboot2 `type == 1` available RAM span, clamping at 32 TiB (`PHYS_MAP_MAX_PHYS`)
    /// and rounding inward to 4 KiB boundaries so partial edge fragments are never allocated.
    pub fn add_available(&mut self, base: u64, end: u64) -> Result<(), MemoryError> {
        if end <= base {
            return Ok(());
        }
        let clamped_end = if end > PHYS_MAP_MAX_PHYS {
            self.clamped_above_32tib = true;
            PHYS_MAP_MAX_PHYS
        } else {
            end
        };
        if base >= PHYS_MAP_MAX_PHYS || clamped_end <= base {
            self.clamped_above_32tib = true;
            return Ok(());
        }
        if clamped_end > self.max_phys_end {
            self.max_phys_end = clamped_end;
        }
        let aligned_start = match align_up_4k(base) {
            Some(a) => a,
            None => return Ok(()),
        };
        let aligned_end = align_down_4k(clamped_end);
        if aligned_end <= aligned_start {
            return Ok(());
        }
        if self.count >= MAX_USABLE_RANGES {
            return Err(MemoryError::RangeTableFull);
        }
        self.usable[self.count] = PhysRange::new(aligned_start, aligned_end);
        self.count += 1;
        Ok(())
    }

    /// Subtract a reserved interval `[base, end)` rounded **outward** to 4 KiB page boundaries.
    pub fn reserve(&mut self, base: u64, end: u64) -> Result<(), MemoryError> {
        if end <= base {
            return Ok(());
        }
        let r_start = align_down_4k(base);
        let r_end = align_up_4k(end).unwrap_or(u64::MAX);

        let mut next = [PhysRange::empty(); MAX_USABLE_RANGES];
        let mut next_count = 0usize;

        for &cur in self.usable.iter().take(self.count) {
            if cur.is_empty() {
                continue;
            }
            if r_end <= cur.start || r_start >= cur.end {
                // Disjoint
                if next_count >= MAX_USABLE_RANGES {
                    return Err(MemoryError::RangeTableFull);
                }
                next[next_count] = cur;
                next_count += 1;
            } else {
                // Left survivor
                if r_start > cur.start {
                    if next_count >= MAX_USABLE_RANGES {
                        return Err(MemoryError::RangeTableFull);
                    }
                    next[next_count] = PhysRange::new(cur.start, r_start);
                    next_count += 1;
                }
                // Right survivor
                if r_end < cur.end {
                    if next_count >= MAX_USABLE_RANGES {
                        return Err(MemoryError::RangeTableFull);
                    }
                    next[next_count] = PhysRange::new(r_end, cur.end);
                    next_count += 1;
                }
            }
        }

        self.usable = next;
        self.count = next_count;
        Ok(())
    }
}

/// Default-deny physical 4 KiB frame allocator covering `[0, MAX_MANAGED_PHYS)`.
/// Every bit defaults to `1` (RESERVED). Only frames explicitly released by a validated
/// `ReservationPlanner` are cleared to `0` (FREE), so reserved regions can never be allocated.
pub struct PhysFrameAllocator {
    used_bitmap: [u64; MAX_MANAGED_FRAMES / 64],
    reserved_bitmap: [u64; MAX_MANAGED_FRAMES / 64],
    /// Global ownership bitset: a physical frame may back at most one user leaf mapping.
    user_mapped_bitmap: [u64; MAX_MANAGED_FRAMES / 64],
    /// Only explicitly user-data allocations may be installed as USER=1 leaf mappings.
    user_eligible_bitmap: [u64; MAX_MANAGED_FRAMES / 64],
    total_free_capacity: usize,
    free_count: usize,
}

impl Default for PhysFrameAllocator {
    fn default() -> Self {
        Self::new_all_reserved()
    }
}

impl PhysFrameAllocator {
    pub const fn new_all_reserved() -> Self {
        Self {
            used_bitmap: [!0u64; MAX_MANAGED_FRAMES / 64],
            reserved_bitmap: [!0u64; MAX_MANAGED_FRAMES / 64],
            user_mapped_bitmap: [0u64; MAX_MANAGED_FRAMES / 64],
            user_eligible_bitmap: [0u64; MAX_MANAGED_FRAMES / 64],
            total_free_capacity: 0,
            free_count: 0,
        }
    }

    /// Populate free frames strictly from the post-reservation usable ranges.
    pub fn init_from_planner(&mut self, planner: &ReservationPlanner) {
        self.used_bitmap = [!0u64; MAX_MANAGED_FRAMES / 64];
        self.reserved_bitmap = [!0u64; MAX_MANAGED_FRAMES / 64];
        self.user_mapped_bitmap = [0u64; MAX_MANAGED_FRAMES / 64];
        self.user_eligible_bitmap = [0u64; MAX_MANAGED_FRAMES / 64];
        self.total_free_capacity = 0;
        self.free_count = 0;

        for r in planner.usable_ranges() {
            let start = r.start;
            let end = r.end.min(MAX_MANAGED_PHYS);
            if end <= start {
                continue;
            }
            let mut addr = start;
            while addr + PAGE_SIZE <= end {
                let idx = (addr / PAGE_SIZE) as usize;
                let word = idx / 64;
                let bit = idx % 64;
                let mask = 1u64 << bit;
                if (self.reserved_bitmap[word] & mask) != 0 {
                    self.reserved_bitmap[word] &= !mask;
                    self.used_bitmap[word] &= !mask;
                    self.total_free_capacity += 1;
                    self.free_count += 1;
                }
                addr += PAGE_SIZE;
            }
        }
    }

    pub fn free_frames(&self) -> usize {
        self.free_count
    }

    pub fn total_usable_frames(&self) -> usize {
        self.total_free_capacity
    }

    pub fn allocated_frames(&self) -> usize {
        self.total_free_capacity.saturating_sub(self.free_count)
    }

    pub fn is_reserved(&self, addr: u64) -> bool {
        if !addr.is_multiple_of(PAGE_SIZE) || addr >= MAX_MANAGED_PHYS {
            return true;
        }
        let idx = (addr / PAGE_SIZE) as usize;
        (self.reserved_bitmap[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    /// Deterministic lowest-free-frame allocation (enables deterministic reuse verification).
    pub fn allocate(&mut self) -> Result<PhysFrame, MemoryError> {
        for (word_idx, word) in self.used_bitmap.iter_mut().enumerate() {
            let free_bits = !*word;
            if free_bits != 0 {
                let bit = free_bits.trailing_zeros() as usize;
                let idx = word_idx * 64 + bit;
                *word |= 1u64 << bit;
                self.free_count -= 1;
                return Ok(PhysFrame {
                    addr: (idx as u64) * PAGE_SIZE,
                    index: idx,
                });
            }
        }
        Err(MemoryError::OutOfMemory)
    }

    /// Allocate a frame explicitly designated for user data mappings.
    /// Generic allocator clients (page tables, kernel stacks, kernel objects) use allocate().
    pub fn allocate_user_frame(&mut self) -> Result<PhysFrame, MemoryError> {
        let frame = self.allocate()?;
        let idx = frame.index;
        self.user_eligible_bitmap[idx / 64] |= 1u64 << (idx % 64);
        Ok(frame)
    }

    /// True only for a currently allocated, non-reserved physical frame.
    pub fn is_allocated(&self, addr: u64) -> bool {
        if !addr.is_multiple_of(PAGE_SIZE) || addr >= MAX_MANAGED_PHYS {
            return false;
        }
        let idx = (addr / PAGE_SIZE) as usize;
        let mask = 1u64 << (idx % 64);
        (self.reserved_bitmap[idx / 64] & mask) == 0
            && (self.used_bitmap[idx / 64] & mask) != 0
    }

    /// True only for a frame obtained through allocate_user_frame().
    pub fn is_user_eligible(&self, addr: u64) -> bool {
        if !addr.is_multiple_of(PAGE_SIZE) || addr >= MAX_MANAGED_PHYS || !self.is_allocated(addr) {
            return false;
        }
        let idx = (addr / PAGE_SIZE) as usize;
        (self.user_eligible_bitmap[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    /// True when this allocated frame is already owned by a user virtual mapping.
    pub fn is_user_mapped(&self, addr: u64) -> bool {
        if !addr.is_multiple_of(PAGE_SIZE) || addr >= MAX_MANAGED_PHYS {
            return false;
        }
        let idx = (addr / PAGE_SIZE) as usize;
        (self.user_mapped_bitmap[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    /// Claim exclusive user-page ownership. This rejects free, reserved, and already-mapped frames.
    pub fn claim_user_mapping(&mut self, addr: u64) -> Result<(), MemoryError> {
        if self.is_reserved(addr) {
            return Err(MemoryError::ReservedFrame);
        }
        if !self.is_allocated(addr) {
            return Err(MemoryError::FrameNotAllocated);
        }
        if !self.is_user_eligible(addr) {
            return Err(MemoryError::FrameNotUserEligible);
        }
        if self.is_user_mapped(addr) {
            return Err(MemoryError::FrameAlreadyUserMapped);
        }
        let idx = (addr / PAGE_SIZE) as usize;
        self.user_mapped_bitmap[idx / 64] |= 1u64 << (idx % 64);
        Ok(())
    }

    /// Release user ownership only after the PTE is cleared and its translation invalidated.
    pub fn release_user_mapping(&mut self, addr: u64) -> Result<(), MemoryError> {
        if !addr.is_multiple_of(PAGE_SIZE) || addr >= MAX_MANAGED_PHYS {
            return Err(if addr >= MAX_MANAGED_PHYS {
                MemoryError::OutOfRange
            } else {
                MemoryError::UnalignedAddress
            });
        }
        let idx = (addr / PAGE_SIZE) as usize;
        let mask = 1u64 << (idx % 64);
        if (self.user_mapped_bitmap[idx / 64] & mask) == 0 {
            return Err(MemoryError::FrameNotUserMapped);
        }
        self.user_mapped_bitmap[idx / 64] &= !mask;
        Ok(())
    }

    pub fn deallocate(&mut self, addr: u64) -> Result<(), MemoryError> {
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::UnalignedAddress);
        }
        if addr >= MAX_MANAGED_PHYS {
            return Err(MemoryError::OutOfRange);
        }
        let idx = (addr / PAGE_SIZE) as usize;
        let word = idx / 64;
        let bit = idx % 64;
        let mask = 1u64 << bit;
        if (self.reserved_bitmap[word] & mask) != 0 {
            return Err(MemoryError::ReservedFrame);
        }
        if (self.used_bitmap[word] & mask) == 0 {
            return Err(MemoryError::DoubleFree);
        }
        if (self.user_mapped_bitmap[word] & mask) != 0 {
            return Err(MemoryError::FrameStillUserMapped);
        }
        self.user_eligible_bitmap[word] &= !mask;
        self.used_bitmap[word] &= !mask;
        self.free_count += 1;
        Ok(())
    }
}

/// Non-elidable volatile zeroization of a 4 KiB frame (`512 x u64`), with volatile read-back check.
/// Does NOT rely on `compiler_fence` as the zeroization mechanism (M2_SPEC v0.2.2 Section 2.4).
pub fn scrub_words_volatile(words: &mut [u64; 512]) -> bool {
    let ptr = words.as_mut_ptr();
    for i in 0..512 {
        unsafe {
            core::ptr::write_volatile(ptr.add(i), 0u64);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    for i in 0..512 {
        let v = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        if v != 0 {
            return false;
        }
    }
    true
}

// --- M1 Legacy Fixed-Base FrameAllocator (retained for M1 unit tests) ---
pub struct FrameAllocator {
    base_addr: u64,
    total_frames: usize,
    used_bitmap: [u64; MAX_FRAMES / 64],
    allocated_count: usize,
}

impl FrameAllocator {
    pub const fn new(base_addr: u64, frame_count: usize) -> Self {
        let clamped = if frame_count > MAX_FRAMES {
            MAX_FRAMES
        } else {
            frame_count
        };
        Self {
            base_addr,
            total_frames: clamped,
            used_bitmap: [0u64; MAX_FRAMES / 64],
            allocated_count: 0,
        }
    }

    pub fn allocated_frames(&self) -> usize {
        self.allocated_count
    }

    pub fn free_frames(&self) -> usize {
        self.total_frames.saturating_sub(self.allocated_count)
    }

    pub fn allocate(&mut self) -> Result<PhysFrame, MemoryError> {
        for idx in 0..self.total_frames {
            let word = idx / 64;
            let bit = idx % 64;
            if (self.used_bitmap[word] & (1u64 << bit)) == 0 {
                self.used_bitmap[word] |= 1u64 << bit;
                self.allocated_count += 1;
                let addr = self.base_addr + (idx as u64) * (FRAME_SIZE as u64);
                return Ok(PhysFrame { addr, index: idx });
            }
        }
        Err(MemoryError::OutOfMemory)
    }

    pub fn deallocate(&mut self, addr: u64) -> Result<(), MemoryError> {
        if addr < self.base_addr {
            return Err(MemoryError::OutOfRange);
        }
        let offset = addr - self.base_addr;
        if !offset.is_multiple_of(FRAME_SIZE as u64) {
            return Err(MemoryError::UnalignedAddress);
        }
        let idx = (offset / (FRAME_SIZE as u64)) as usize;
        if idx >= self.total_frames {
            return Err(MemoryError::OutOfRange);
        }
        let word = idx / 64;
        let bit = idx % 64;
        if (self.used_bitmap[word] & (1u64 << bit)) == 0 {
            return Err(MemoryError::DoubleFree);
        }
        self.used_bitmap[word] &= !(1u64 << bit);
        self.allocated_count -= 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_dealloc_and_reject_double_free() {
        let mut alloc = FrameAllocator::new(0x0100_0000, 4);
        assert_eq!(alloc.free_frames(), 4);
        let f0 = alloc.allocate().unwrap();
        let f1 = alloc.allocate().unwrap();
        assert_eq!(f0.addr, 0x0100_0000);
        assert_eq!(f1.addr, 0x0100_1000);
        alloc.deallocate(f0.addr).unwrap();
        assert_eq!(alloc.deallocate(f0.addr), Err(MemoryError::DoubleFree));
        assert_eq!(alloc.deallocate(0x0100_0005), Err(MemoryError::UnalignedAddress));
        assert_eq!(alloc.deallocate(0x0010_0000), Err(MemoryError::OutOfRange));
    }

    #[test]
    fn planner_clamps_32tib_and_never_allocates_reserved_frames() {
        let mut p = ReservationPlanner::new();
        // Low + normal RAM + RAM beyond 32 TiB
        p.add_available(0x0000_0000, 0x0009_FC00).unwrap();
        p.add_available(0x0010_0000, 0x0030_0000).unwrap();
        p.add_available(PHYS_MAP_MAX_PHYS - 0x2000, PHYS_MAP_MAX_PHYS + 0x10_0000)
            .unwrap();
        assert!(p.clamped_above_32tib);
        assert_eq!(p.max_phys_end, PHYS_MAP_MAX_PHYS);

        // Mandatory reservations (non-page-aligned inputs must round outward!)
        let reservations = [
            PhysRange::new(0x0000_0000, 0x0010_0000), // First 1 MiB
            PhysRange::new(0x0010_0000, 0x0014_2123), // Kernel image -> rounds to 0x0014_3000
            PhysRange::new(0x0018_0500, 0x0018_1200), // Multiboot2 info -> 0x0018_0000..0x0018_2000
            PhysRange::new(0x0020_0000, 0x0021_0000), // Boot module
            PhysRange::new(0x0028_0000, 0x0029_0000), // Non-type-1 firmware hole
        ];
        for r in reservations {
            p.reserve(r.start, r.end).unwrap();
        }

        let mut alloc = PhysFrameAllocator::new_all_reserved();
        alloc.init_from_planner(&p);
        assert!(alloc.free_frames() > 0);

        // Trying to free a reserved frame must fail with ReservedFrame
        assert_eq!(alloc.deallocate(0x0010_0000), Err(MemoryError::ReservedFrame));

        // Exhaust allocator and prove NO allocated frame overlaps ANY reservation
        let mut count = 0usize;
        while let Ok(f) = alloc.allocate() {
            let fr = PhysRange::new(f.addr, f.addr + PAGE_SIZE);
            for r in reservations {
                let r_aligned = PhysRange::new(align_down_4k(r.start), align_up_4k(r.end).unwrap());
                assert!(!fr.overlaps(r_aligned), "Allocated reserved frame {:#x}", f.addr);
            }
            assert!(f.addr < PHYS_MAP_MAX_PHYS);
            count += 1;
        }
        assert_eq!(count, alloc.total_usable_frames());
    }

    #[test]
    fn user_frame_ownership_is_exclusive_and_blocks_free_until_release() {
        let mut p = ReservationPlanner::new();
        p.add_available(0x0020_0000, 0x0021_0000).unwrap();
        let mut alloc = PhysFrameAllocator::new_all_reserved();
        alloc.init_from_planner(&p);

        let frame = alloc.allocate_user_frame().unwrap();
        assert!(alloc.is_allocated(frame.addr));
        assert!(!alloc.is_user_mapped(frame.addr));
        alloc.claim_user_mapping(frame.addr).unwrap();
        assert!(alloc.is_user_mapped(frame.addr));
        assert_eq!(alloc.claim_user_mapping(frame.addr), Err(MemoryError::FrameAlreadyUserMapped));
        assert_eq!(alloc.deallocate(frame.addr), Err(MemoryError::FrameStillUserMapped));
        alloc.release_user_mapping(frame.addr).unwrap();
        assert!(!alloc.is_user_mapped(frame.addr));
        alloc.deallocate(frame.addr).unwrap();
        assert_eq!(alloc.release_user_mapping(frame.addr), Err(MemoryError::FrameNotUserMapped));

        assert_eq!(alloc.claim_user_mapping(0x0010_0000), Err(MemoryError::ReservedFrame));
        // A formerly allocated frame returned to the allocator is free, not reserved.
        assert_eq!(alloc.claim_user_mapping(frame.addr), Err(MemoryError::FrameNotAllocated));

        // Generic kernel allocations must never be eligible for USER=1 leaf mappings.
        let kernel_frame = alloc.allocate().unwrap();
        assert!(!alloc.is_user_eligible(kernel_frame.addr));
        assert_eq!(
            alloc.claim_user_mapping(kernel_frame.addr),
            Err(MemoryError::FrameNotUserEligible)
        );
        alloc.deallocate(kernel_frame.addr).unwrap();

        // User eligibility is removed on free and can be re-established only through the
        // dedicated user-data allocation API.
        let next_user = alloc.allocate_user_frame().unwrap();
        assert!(alloc.is_user_eligible(next_user.addr));
        alloc.deallocate(next_user.addr).unwrap();
        assert!(!alloc.is_user_eligible(next_user.addr));
    }

    #[test]
    fn volatile_scrub_zeroes_and_deterministic_reuse() {
        let mut buf = [0xA5A5_A5A5_A5A5_A5A5u64; 512];
        assert!(scrub_words_volatile(&mut buf));
        assert!(buf.iter().all(|&w| w == 0));

        let mut p = ReservationPlanner::new();
        p.add_available(0x0020_0000, 0x0021_0000).unwrap();
        let mut alloc = PhysFrameAllocator::new_all_reserved();
        alloc.init_from_planner(&p);

        let f_a = alloc.allocate_user_frame().unwrap();
        alloc.deallocate(f_a.addr).unwrap();
        let f_b = alloc.allocate().unwrap();
        assert_eq!(f_a.addr, f_b.addr);
    }
}
