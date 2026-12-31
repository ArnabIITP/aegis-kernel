//! Transactional fixed-address ELF64 image loader (M2-D).
//!
//! This module is intentionally independent of CPL3 entry and exception return. It validates
//! the complete ELF before allocating anything, constructs all mappings while the master PML4
//! remains active, and tears down every private mapping/frame/table on any failure.

use aegis_abi::layout::{
    PAGE_SIZE, USER_STACK_BOTTOM, USER_STACK_TOP,
};
use crate::elf64::{validate_elf64, ElfError, ElfLoadPlan, LoadSegmentPlan};
use crate::memory::{MemoryError, PhysFrameAllocator};
use crate::paging::{
    audit_user_pml4, create_user_pml4, destroy_user_address_space, map_user_page,
    AliasAuditScratch, KernelSectionLayout, PagingError, PhysTableAccess,
    UserAddressSpaceAuditError, PTE_NX, PTE_USER, PTE_WRITABLE,
};

/// Extends page-table access with byte access to ordinary physical frames through their
/// writable HHDM aliases. The loader writes only before a frame is mapped; executable frames
/// are therefore never written after map_user_page() downgrades their HHDM alias to RO+NX.
pub trait PhysFrameContentAccess: PhysTableAccess {
    fn frame_bytes(&self, frame_phys: u64) -> Option<&[u8; PAGE_SIZE as usize]>;
    fn frame_bytes_mut(&mut self, frame_phys: u64) -> Option<&mut [u8; PAGE_SIZE as usize]>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfLoadError {
    InvalidActiveAddressSpace,
    Elf(ElfError),
    Memory(MemoryError),
    Paging(PagingError),
    FrameBytesUnavailable,
    Audit(UserAddressSpaceAuditError),
    RollbackFailed,
}

/// A fully mapped but not yet executable user image. Possession of this value does not
/// authorize Ring 3 entry; M2D-04 owns that transition.
#[derive(Debug)]
pub struct LoadedUserImage {
    pub root_phys: u64,
    pub entry: u64,
    pub user_stack_top: u64,
    pub plan: ElfLoadPlan,
}

fn free_unmapped_frame<A: PhysFrameContentAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    frame_phys: u64,
) -> Result<(), ElfLoadError> {
    access.zero_frame(frame_phys);
    alloc.deallocate(frame_phys).map_err(ElfLoadError::Memory)
}

fn rollback_address_space<A: PhysFrameContentAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    root_phys: u64,
    master_pml4_phys: u64,
    active_pml4_phys: u64,
    invalidate: &mut impl FnMut(u64),
) -> Result<(), ElfLoadError> {
    destroy_user_address_space(
        access,
        alloc,
        root_phys,
        master_pml4_phys,
        active_pml4_phys,
        invalidate,
    )
    .map_err(|_| ElfLoadError::RollbackFailed)
}

fn copy_segment_page<A: PhysFrameContentAccess>(
    access: &mut A,
    elf_bytes: &[u8],
    segment: &LoadSegmentPlan,
    page_va: u64,
    frame_phys: u64,
) -> Result<(), ElfLoadError> {
    // Allocation has already zeroed the complete page. Copy only the initialized file-backed
    // intersection; BSS bytes and leading/trailing page padding retain their zero values.
    let page_end = page_va
        .checked_add(PAGE_SIZE)
        .ok_or(ElfLoadError::Elf(ElfError::SegmentVaddrOverflow))?;
    let initialized_end = segment
        .vaddr
        .checked_add(segment.filesz)
        .ok_or(ElfLoadError::Elf(ElfError::SegmentVaddrOverflow))?;
    let copy_start = page_va.max(segment.vaddr);
    let copy_end = page_end.min(initialized_end);
    if copy_start >= copy_end {
        return Ok(());
    }

    let source_start = segment
        .file_offset
        .checked_add(copy_start - segment.vaddr)
        .ok_or(ElfLoadError::Elf(ElfError::SegmentFileRangeOverflow))?;
    let source_end = source_start
        .checked_add(copy_end - copy_start)
        .ok_or(ElfLoadError::Elf(ElfError::SegmentFileRangeOverflow))?;
    let source_start = usize::try_from(source_start)
        .map_err(|_| ElfLoadError::Elf(ElfError::SegmentFileOutOfBounds))?;
    let source_end = usize::try_from(source_end)
        .map_err(|_| ElfLoadError::Elf(ElfError::SegmentFileOutOfBounds))?;
    let destination_start = usize::try_from(copy_start - page_va)
        .map_err(|_| ElfLoadError::Elf(ElfError::SegmentVaddrOverflow))?;
    let destination_end = destination_start
        .checked_add(source_end - source_start)
        .ok_or(ElfLoadError::Elf(ElfError::SegmentVaddrOverflow))?;

    let source = elf_bytes
        .get(source_start..source_end)
        .ok_or(ElfLoadError::Elf(ElfError::SegmentFileOutOfBounds))?;
    let destination = access
        .frame_bytes_mut(frame_phys)
        .ok_or(ElfLoadError::FrameBytesUnavailable)?;
    destination
        .get_mut(destination_start..destination_end)
        .ok_or(ElfLoadError::FrameBytesUnavailable)?
        .copy_from_slice(source);
    Ok(())
}

/// Validate and transactionally load one static ELF64 executable.
///
/// The caller must keep the master PML4 active throughout this call. The function first
/// validates all ELF bytes without allocating, then creates one private PML4, loads each
/// segment page (zero -> copy -> final map), maps the fixed 64 KiB RW+NX user stack, and
/// performs the global W^X audit. Any failure after PML4 creation tears the partial address
/// space down on the master root, restoring executable HHDM aliases and scrubbing/freeing
/// mapped frames and private tables. A just-allocated page that failed before publication is
/// scrubbed/freed separately before the address-space rollback.
#[allow(clippy::too_many_arguments)] // explicit memory, address-space, audit, and TLB inputs are architectural state
pub fn load_elf64_transactional<A: PhysFrameContentAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    active_pml4_phys: u64,
    elf_bytes: &[u8],
    sections: &KernelSectionLayout,
    audit_scratch: &mut AliasAuditScratch,
    mut invalidate: impl FnMut(u64),
) -> Result<LoadedUserImage, ElfLoadError> {
    let master_root = master_pml4_phys & crate::paging::PTE_ADDR_MASK;
    if master_root == 0 || (active_pml4_phys & crate::paging::PTE_ADDR_MASK) != master_root {
        return Err(ElfLoadError::InvalidActiveAddressSpace);
    }

    // This is deliberately the first fallible ELF operation and occurs before any allocation.
    let plan = validate_elf64(elf_bytes).map_err(ElfLoadError::Elf)?;
    let root_phys = create_user_pml4(access, alloc, master_root)
        .map_err(ElfLoadError::Paging)?;

    for segment in plan.segments() {
        let mut page_va = segment.page_start;
        while page_va < segment.page_end {
            let frame = match alloc.allocate_user_frame() {
                Ok(frame) => frame,
                Err(error) => {
                    rollback_address_space(
                        access, alloc, root_phys, master_root, master_root, &mut invalidate,
                    )?;
                    return Err(ElfLoadError::Memory(error));
                }
            };
            access.zero_frame(frame.addr);

            if let Err(error) = copy_segment_page(access, elf_bytes, segment, page_va, frame.addr) {
                free_unmapped_frame(access, alloc, frame.addr)?;
                rollback_address_space(
                    access, alloc, root_phys, master_root, master_root, &mut invalidate,
                )?;
                return Err(error);
            }

            // map_user_page downgrades the frame's HHDM alias before publishing RX PTEs.
            // No access to frame bytes occurs after this call for an executable segment.
            if let Err(error) = map_user_page(
                access,
                alloc,
                master_root,
                root_phys,
                page_va,
                frame.addr,
                segment.perms.to_user_pte_flags(),
                &mut invalidate,
            ) {
                free_unmapped_frame(access, alloc, frame.addr)?;
                rollback_address_space(
                    access, alloc, root_phys, master_root, master_root, &mut invalidate,
                )?;
                return Err(ElfLoadError::Paging(error));
            }

            page_va = page_va
                .checked_add(PAGE_SIZE)
                .ok_or(ElfLoadError::Elf(ElfError::SegmentVaddrOverflow))?;
        }
    }

    // Fixed 64 KiB initial stack. USER_STACK_GUARD_BASE, the null guard, and the reserved gap
    // are intentionally left unmapped.
    let mut stack_va = USER_STACK_BOTTOM;
    while stack_va < USER_STACK_TOP {
        let frame = match alloc.allocate_user_frame() {
            Ok(frame) => frame,
            Err(error) => {
                rollback_address_space(
                    access, alloc, root_phys, master_root, master_root, &mut invalidate,
                )?;
                return Err(ElfLoadError::Memory(error));
            }
        };
        access.zero_frame(frame.addr);
        if let Err(error) = map_user_page(
            access,
            alloc,
            master_root,
            root_phys,
            stack_va,
            frame.addr,
            PTE_USER | PTE_WRITABLE | PTE_NX,
            &mut invalidate,
        ) {
            free_unmapped_frame(access, alloc, frame.addr)?;
            rollback_address_space(
                access, alloc, root_phys, master_root, master_root, &mut invalidate,
            )?;
            return Err(ElfLoadError::Paging(error));
        }
        stack_va = stack_va
            .checked_add(PAGE_SIZE)
            .ok_or(ElfLoadError::Paging(PagingError::InvalidUserAddress))?;
    }

    let audit = audit_user_pml4(
        access,
        root_phys,
        master_root,
        sections,
        audit_scratch,
    );
    if let Err(error) = audit {
        rollback_address_space(
            access, alloc, root_phys, master_root, master_root, &mut invalidate,
        )?;
        return Err(ElfLoadError::Audit(error));
    }

    Ok(LoadedUserImage {
        root_phys,
        entry: plan.entry,
        user_stack_top: USER_STACK_TOP,
        plan,
    })
}

/// Tear down an image returned by load_elf64_transactional(). The master CR3 must already
/// be active. All user pages/stack frames and private page tables are scrubbed and released;
/// permanent shared master-HHDM huge-page splits are intentionally retained.
pub fn destroy_loaded_user_image<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    active_pml4_phys: u64,
    image: &LoadedUserImage,
    invalidate: impl FnMut(u64),
) -> Result<(), PagingError> {
    destroy_user_address_space(
        access,
        alloc,
        image.root_phys,
        master_pml4_phys,
        active_pml4_phys,
        invalidate,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf64::{EM_X86_64, ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE};
    use crate::paging::{
        build_master_kernel_pml4, lookup_effective, map_user_page, unmap_user_page,
        AliasAuditScratch, KernelSectionLayout, PhysTableAccess,
    };
    use crate::memory::{PhysRange, ReservationPlanner};
    use aegis_abi::layout::{
        PHYS_MAP_BASE, USER_MIN_ADDR, USER_RESERVED_GAP_START, USER_STACK_BOTTOM,
        USER_STACK_GUARD_BASE, USER_STACK_TOP,
    };
    use std::vec;
    use std::vec::Vec;

    struct MockPhysMem {
        frames: Vec<[u64; 512]>,
    }

    impl MockPhysMem {
        fn new(num_frames: usize) -> Self {
            Self { frames: vec![[0u64; 512]; num_frames] }
        }

        fn bytes(&self, phys: u64) -> &[u8; PAGE_SIZE as usize] {
            unsafe { &*(&self.frames[(phys / PAGE_SIZE) as usize] as *const [u64; 512] as *const [u8; 4096]) }
        }

        fn bytes_mut(&mut self, phys: u64) -> &mut [u8; PAGE_SIZE as usize] {
            unsafe { &mut *(&mut self.frames[(phys / PAGE_SIZE) as usize] as *mut [u64; 512] as *mut [u8; 4096]) }
        }
    }

    impl PhysTableAccess for MockPhysMem {
        fn table_entries(&self, table_phys: u64) -> &[u64; 512] {
            &self.frames[(table_phys / PAGE_SIZE) as usize]
        }

        fn table_entries_mut(&mut self, table_phys: u64) -> &mut [u64; 512] {
            &mut self.frames[(table_phys / PAGE_SIZE) as usize]
        }

        fn zero_frame(&mut self, frame_phys: u64) {
            self.frames[(frame_phys / PAGE_SIZE) as usize].fill(0);
        }
    }

    impl PhysFrameContentAccess for MockPhysMem {
        fn frame_bytes(&self, frame_phys: u64) -> Option<&[u8; PAGE_SIZE as usize]> {
            self.frames.get((frame_phys / PAGE_SIZE) as usize).map(|_| self.bytes(frame_phys))
        }

        fn frame_bytes_mut(&mut self, frame_phys: u64) -> Option<&mut [u8; PAGE_SIZE as usize]> {
            if (frame_phys / PAGE_SIZE) as usize >= self.frames.len() {
                return None;
            }
            Some(self.bytes_mut(frame_phys))
        }
    }

    fn fixture() -> (MockPhysMem, PhysFrameAllocator, u64, KernelSectionLayout) {
        let mut memory = MockPhysMem::new(2048); // 8 MiB simulated RAM
        let sections = KernelSectionLayout {
            boot_phys: PhysRange::new(0x0010_0000, 0x0010_2000),
            text_phys: PhysRange::new(0x0010_2000, 0x0010_6000),
            rodata_phys: PhysRange::new(0x0010_6000, 0x0010_8000),
            data_bss_phys: PhysRange::new(0x0010_8000, 0x0010_C000),
            full_kernel_phys: PhysRange::new(0x0010_0000, 0x0010_C000),
        };
        let mut planner = ReservationPlanner::new();
        planner.add_available(0, 0x0080_0000).unwrap();
        planner.reserve(0, 0x0010_0000).unwrap();
        planner.reserve(sections.full_kernel_phys.start, sections.full_kernel_phys.end).unwrap();
        planner.reserve(0x0010_C000, 0x0020_0000).unwrap();
        let mut allocator = PhysFrameAllocator::new_all_reserved();
        allocator.init_from_planner(&planner);
        let (master, _) = build_master_kernel_pml4(
            &mut memory, &mut allocator, &sections, 0x0080_0000, false,
        ).unwrap();
        (memory, allocator, master, sections)
    }

    fn sample_elf() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x3100];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // little endian
        bytes[6] = 1; // current ident version
        bytes[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        bytes[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
        bytes[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
        bytes[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
        bytes[56..58].copy_from_slice(&3u16.to_le_bytes());

        let phdrs = [
            (PT_LOAD, PF_R | PF_X, 0x1000u64, 0x0040_0000u64, 0x20u64, 0x20u64, 0x1000u64),
            (PT_LOAD, PF_R, 0x2000u64, 0x0040_1000u64, 0x01u64, 0x01u64, 0x1000u64),
            (PT_LOAD, PF_R | PF_W, 0x3000u64, 0x0040_2000u64, 0x01u64, 0x30u64, 0x1000u64),
        ];
        for (i, (kind, flags, offset, vaddr, filesz, memsz, align)) in phdrs.into_iter().enumerate() {
            let off = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
            bytes[off..off+4].copy_from_slice(&kind.to_le_bytes());
            bytes[off+4..off+8].copy_from_slice(&flags.to_le_bytes());
            bytes[off+8..off+16].copy_from_slice(&offset.to_le_bytes());
            bytes[off+16..off+24].copy_from_slice(&vaddr.to_le_bytes());
            bytes[off+32..off+40].copy_from_slice(&filesz.to_le_bytes());
            bytes[off+40..off+48].copy_from_slice(&memsz.to_le_bytes());
            bytes[off+48..off+56].copy_from_slice(&align.to_le_bytes());
        }
        bytes[0x1000..0x1020].copy_from_slice(&[0xA5; 0x20]);
        bytes[0x2000] = 0x52;
        bytes[0x3000] = 0x57;
        bytes
    }

    fn prime_hhdm_splits(
        memory: &mut MockPhysMem,
        allocator: &mut PhysFrameAllocator,
        master: u64,
    ) {
        // The fixture exposes RAM in three 2 MiB regions above the reserved/kernel range.
        // Warm every corresponding HHDM split before recording any transactional baseline.
        // The split page tables belong to the shared master map and intentionally survive
        // every per-process teardown.
        for (range_start, range_end) in [
            (0x0020_0000u64, 0x0040_0000u64),
            (0x0040_0000u64, 0x0060_0000u64),
            (0x0060_0000u64, 0x0080_0000u64),
        ] {
            let user_root = create_user_pml4(memory, allocator, master).unwrap();
            let mut held = Vec::new();
            let code_frame = loop {
                let frame = allocator.allocate_user_frame().unwrap();
                if frame.addr >= range_start && frame.addr < range_end {
                    break frame;
                }
                held.push(frame.addr);
            };
            memory.zero_frame(code_frame.addr);
            map_user_page(
                memory,
                allocator,
                master,
                user_root,
                USER_MIN_ADDR,
                code_frame.addr,
                PTE_USER,
                |_| {},
            )
            .unwrap();
            unmap_user_page(
                memory,
                allocator,
                master,
                user_root,
                USER_MIN_ADDR,
                |_| {},
            )
            .unwrap();
            destroy_user_address_space(
                memory,
                allocator,
                user_root,
                master,
                master,
                |_| {},
            )
            .unwrap();
            for phys in held {
                allocator.deallocate(phys).unwrap();
            }
        }
    }

    fn verify_reclaimed_frames_are_zero(
        memory: &mut MockPhysMem,
        allocator: &mut PhysFrameAllocator,
        count: usize,
    ) {
        let mut reclaimed = Vec::new();
        for _ in 0..count {
            let frame = allocator.allocate().unwrap();
            assert!(memory.bytes(frame.addr).iter().all(|byte| *byte == 0));
            reclaimed.push(frame.addr);
        }
        for phys in reclaimed {
            allocator.deallocate(phys).unwrap();
        }
    }

    #[test]
    fn m2d03_loads_rx_ro_rw_bss_and_guarded_stack_transactionally() {
        let (mut memory, mut allocator, master, sections) = fixture();
        prime_hhdm_splits(&mut memory, &mut allocator, master);
        let baseline = allocator.free_frames();
        let elf = sample_elf();
        let mut scratch = AliasAuditScratch::new();
        let image = load_elf64_transactional(
            &mut memory, &mut allocator, master, master, &elf, &sections, &mut scratch, |_| {},
        ).unwrap();

        assert_eq!(image.entry, USER_MIN_ADDR);
        assert_eq!(image.user_stack_top, USER_STACK_TOP);

        let code = lookup_effective(&memory, image.root_phys, USER_MIN_ADDR).unwrap();
        assert!(!code.1 && code.2 && code.3);
        assert_eq!(memory.bytes(code.0)[..0x20], elf[0x1000..0x1020]);
        let code_alias = lookup_effective(&memory, master, PHYS_MAP_BASE + code.0).unwrap();
        assert!(!code_alias.1 && !code_alias.2 && !code_alias.3);

        let ro = lookup_effective(&memory, image.root_phys, USER_MIN_ADDR + PAGE_SIZE).unwrap();
        assert!(!ro.1 && !ro.2 && ro.3);
        assert_eq!(memory.bytes(ro.0)[0], 0x52);

        let rw = lookup_effective(&memory, image.root_phys, USER_MIN_ADDR + 2 * PAGE_SIZE).unwrap();
        assert!(rw.1 && !rw.2 && rw.3);
        assert_eq!(memory.bytes(rw.0)[0], 0x57);
        assert_eq!(memory.bytes(rw.0)[0x01..0x10], [0u8; 15]);
        assert_eq!(memory.bytes(rw.0)[0x10..0x20], [0u8; 16]);
        assert_eq!(memory.bytes(rw.0)[0x20..0x30], [0u8; 16]);

        for page in 0..16u64 {
            let va = USER_STACK_BOTTOM + page * PAGE_SIZE;
            let mapping = lookup_effective(&memory, image.root_phys, va).unwrap();
            assert!(mapping.1 && !mapping.2 && mapping.3);
        }
        assert!(lookup_effective(&memory, image.root_phys, USER_STACK_GUARD_BASE).is_none());
        assert!(lookup_effective(&memory, image.root_phys, USER_MIN_ADDR - PAGE_SIZE).is_none());
        assert!(lookup_effective(&memory, image.root_phys, USER_RESERVED_GAP_START).is_none());
        assert!(lookup_effective(&memory, image.root_phys, 0).is_none());
        audit_user_pml4(&memory, image.root_phys, master, &sections, &mut scratch).unwrap();

        destroy_loaded_user_image(&mut memory, &mut allocator, master, master, &image, |_| {}).unwrap();
        assert_eq!(allocator.free_frames(), baseline);
    }

    #[test]
    fn m2d03_oom_in_second_segment_rolls_back_rx_frame_and_private_tables() {
        let (mut memory, mut allocator, master, sections) = fixture();
        prime_hhdm_splits(&mut memory, &mut allocator, master);
        let mut held = Vec::new();
        while allocator.free_frames() > 5 {
            held.push(allocator.allocate().unwrap().addr);
        }
        let baseline = allocator.free_frames();
        let elf = sample_elf();
        let mut scratch = AliasAuditScratch::new();
        assert!(matches!(
            load_elf64_transactional(
                &mut memory, &mut allocator, master, master, &elf, &sections, &mut scratch, |_| {},
            ),
            Err(ElfLoadError::Memory(MemoryError::OutOfMemory))
        ));
        assert_eq!(allocator.free_frames(), baseline);
        verify_reclaimed_frames_are_zero(&mut memory, &mut allocator, 5);
        assert_eq!(allocator.free_frames(), baseline);
        for phys in held { allocator.deallocate(phys).unwrap(); }
    }

    #[test]
    fn m2d03_oom_halfway_through_stack_rolls_back_all_image_pages() {
        let (mut memory, mut allocator, master, sections) = fixture();
        prime_hhdm_splits(&mut memory, &mut allocator, master);
        let mut held = Vec::new();
        while allocator.free_frames() > 18 {
            held.push(allocator.allocate().unwrap().addr);
        }
        let baseline = allocator.free_frames();
        let elf = sample_elf();
        let mut scratch = AliasAuditScratch::new();
        assert!(matches!(
            load_elf64_transactional(
                &mut memory, &mut allocator, master, master, &elf, &sections, &mut scratch, |_| {},
            ),
            Err(ElfLoadError::Memory(MemoryError::OutOfMemory))
        ));
        assert_eq!(allocator.free_frames(), baseline);
        verify_reclaimed_frames_are_zero(&mut memory, &mut allocator, 18);
        assert_eq!(allocator.free_frames(), baseline);
        for phys in held { allocator.deallocate(phys).unwrap(); }
    }

    #[test]
    fn m2d03_rejects_truncated_elf_before_any_allocation() {
        let (mut memory, mut allocator, master, sections) = fixture();
        let baseline = allocator.free_frames();
        let mut scratch = AliasAuditScratch::new();
        let elf = sample_elf();
        assert!(matches!(
            load_elf64_transactional(
                &mut memory, &mut allocator, master, master, &elf[..63], &sections, &mut scratch, |_| {},
            ),
            Err(ElfLoadError::Elf(ElfError::BufferTooSmall))
        ));
        assert_eq!(allocator.free_frames(), baseline);
    }
}
