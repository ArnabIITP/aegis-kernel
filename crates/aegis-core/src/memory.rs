//! Bitmap Physical Frame Allocator (4 KiB frames) with bounds, alignment, and double-free checks.
//!
//! Milestone M1 scope: tracks physical frame allocation bitmaps in memory.
//! Actual zeroing/scrubbing of physical RAM contents is performed by the Ring 0
//! virtual-memory layer in Milestone M2 when mapping and unmapping frames.

pub const FRAME_SIZE: usize = 4096;
pub const MAX_FRAMES: usize = 1024; // 4 MiB managed kernel pool for M1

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
}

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

    pub fn is_allocated(&self, index: usize) -> bool {
        if index >= self.total_frames {
            return false;
        }
        let word = index / 64;
        let bit = index % 64;
        (self.used_bitmap[word] & (1u64 << bit)) != 0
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
        assert_eq!(alloc.allocated_frames(), 2);

        alloc.deallocate(f0.addr).unwrap();
        assert_eq!(alloc.deallocate(f0.addr), Err(MemoryError::DoubleFree));
        assert_eq!(alloc.deallocate(0x0100_0005), Err(MemoryError::UnalignedAddress));
        assert_eq!(alloc.deallocate(0x0010_0000), Err(MemoryError::OutOfRange));
    }

    #[test]
    fn exhausts_cleanly_with_oom() {
        let mut alloc = FrameAllocator::new(0x0200_0000, 2);
        assert!(alloc.allocate().is_ok());
        assert!(alloc.allocate().is_ok());
        assert_eq!(alloc.allocate(), Err(MemoryError::OutOfMemory));
    }
}
