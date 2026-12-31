//! Bare-metal M2-A Kernel Memory Subsystem:
//! - HHDM `PhysTableAccess` implementation
//! - Volatile physical frame scrubbing (`scrub_phys_frame`)
//! - CPU control-register & descriptor inspection helpers (`read_cr3`, `write_cr3`, `read_rsp`, `sgdt`, `sidt`)

use aegis_abi::layout::{phys_to_hhdm, PHYS_MAP_BASE};
use aegis_core::memory::{scrub_words_volatile, MemoryError, PhysFrame, PhysFrameAllocator};
use aegis_core::paging::{
    audit_user_pml4, create_user_pml4, destroy_user_address_space, map_user_page,
    unmap_user_page, validate_user_buffer, AliasAuditScratch, AliasAuditSummary,
    KernelSectionLayout, PagingError, PhysTableAccess, UserAddressSpaceAuditError,
    UserBufferError, PTE_ADDR_MASK,
};
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, Ordering};
use core::arch::asm;
use aegis_core::loader::PhysFrameContentAccess;

pub struct HhdmTableAccess;

impl PhysTableAccess for HhdmTableAccess {
    fn table_entries(&self, table_phys: u64) -> &[u64; 512] {
        let virt = phys_to_hhdm(table_phys).expect("table_phys outside 32 TiB HHDM");
        unsafe { &*(virt as *const [u64; 512]) }
    }

    fn table_entries_mut(&mut self, table_phys: u64) -> &mut [u64; 512] {
        let virt = phys_to_hhdm(table_phys).expect("table_phys outside 32 TiB HHDM");
        unsafe { &mut *(virt as *mut [u64; 512]) }
    }

    fn zero_frame(&mut self, frame_phys: u64) {
        let ok = scrub_phys_frame(frame_phys);
        assert!(ok, "volatile frame zeroization read-back failed");
    }
}

impl PhysFrameContentAccess for HhdmTableAccess {
    fn frame_bytes(&self, frame_phys: u64) -> Option<&[u8; aegis_abi::layout::PAGE_SIZE as usize]> {
        if !frame_phys.is_multiple_of(aegis_abi::layout::PAGE_SIZE) {
            return None;
        }
        let virt = phys_to_hhdm(frame_phys)?;
        Some(unsafe { &*(virt as *const [u8; aegis_abi::layout::PAGE_SIZE as usize]) })
    }

    fn frame_bytes_mut(&mut self, frame_phys: u64) -> Option<&mut [u8; aegis_abi::layout::PAGE_SIZE as usize]> {
        if !frame_phys.is_multiple_of(aegis_abi::layout::PAGE_SIZE) {
            return None;
        }
        let virt = phys_to_hhdm(frame_phys)?;
        Some(unsafe { &mut *(virt as *mut [u8; aegis_abi::layout::PAGE_SIZE as usize]) })
    }
}

/// Non-elidable volatile zeroization of a physical 4 KiB frame via its R+W+NX HHDM alias.
pub fn scrub_phys_frame(phys: u64) -> bool {
    let virt = match phys_to_hhdm(phys) {
        Some(v) => v,
        None => return false,
    };
    let words = unsafe { &mut *(virt as *mut [u64; 512]) };
    scrub_words_volatile(words)
}

/// Allocate a kernel-owned physical frame and scrub it before returning.
pub fn alloc_zeroed_frame(alloc: &mut PhysFrameAllocator) -> Result<PhysFrame, MemoryError> {
    let frame = alloc.allocate()?;
    if !scrub_phys_frame(frame.addr) {
        alloc.deallocate(frame.addr)?;
        return Err(MemoryError::OutOfRange);
    }
    Ok(frame)
}

/// Allocate an explicitly user-eligible data frame and scrub all bytes before returning.
pub fn alloc_zeroed_user_frame(
    alloc: &mut PhysFrameAllocator,
) -> Result<PhysFrame, MemoryError> {
    let frame = alloc.allocate_user_frame()?;
    if !scrub_phys_frame(frame.addr) {
        alloc.deallocate(frame.addr)?;
        return Err(MemoryError::OutOfRange);
    }
    Ok(frame)
}

/// Scrub all 4,096 bytes with volatile writes and return the frame to the physical allocator.
pub fn free_and_scrub_frame(alloc: &mut PhysFrameAllocator, phys: u64) -> Result<(), MemoryError> {
    if alloc.is_reserved(phys) {
        return Err(MemoryError::ReservedFrame);
    }
    if !scrub_phys_frame(phys) {
        return Err(MemoryError::OutOfRange);
    }
    alloc.deallocate(phys)
}

#[inline]
pub fn read_cr3() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub unsafe fn write_cr3(pml4_phys: u64) {
    asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
}

#[inline]
pub fn read_rsp() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, rsp", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub fn read_rip() -> u64 {
    let val: u64;
    unsafe {
        asm!("lea {}, [rip + 0]", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[repr(C, packed)]
struct DescTablePtr {
    limit: u16,
    base: u64,
}

pub fn read_gdtr_base() -> u64 {
    let mut ptr = DescTablePtr { limit: 0, base: 0 };
    unsafe {
        asm!("sgdt [{}]", in(reg) &mut ptr, options(nostack, preserves_flags));
    }
    ptr.base
}

pub fn read_idtr_base() -> u64 {
    let mut ptr = DescTablePtr { limit: 0, base: 0 };
    unsafe {
        asm!("sidt [{}]", in(reg) &mut ptr, options(nostack, preserves_flags));
    }
    ptr.base
}

/// Read a physical byte slice safely through the HHDM window (caller ensures bounds).
pub unsafe fn hhdm_slice<'a>(phys_start: u64, len: usize) -> Option<&'a [u8]> {
    let end = phys_start.checked_add(len as u64)?;
    let _ = phys_to_hhdm(phys_start)?;
    if end > aegis_abi::layout::PHYS_MAP_MAX_PHYS {
        return None;
    }
    let ptr = (PHYS_MAP_BASE + phys_start) as *const u8;
    Some(core::slice::from_raw_parts(ptr, len))
}


/// Serializes allocator/page-table mutation and shared-HHDM alias permission changes.
/// M2 is a single-core prototype: disabling maskable interrupts plus this lock is sufficient
/// for the current execution model. SMP support must replace INVLPG with remote shootdowns and
/// a cross-core lock before enabling additional CPUs.
static USER_VM_LOCK: AtomicBool = AtomicBool::new(false);

pub(crate) struct UserVmGuard {
    saved_rflags: u64,
}

impl UserVmGuard {
    fn acquire() -> Self {
        let saved_rflags: u64;
        unsafe {
            asm!(
                "pushfq",
                "pop {flags}",
                "cli",
                flags = out(reg) saved_rflags,
            );
        }
        while USER_VM_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
        Self { saved_rflags }
    }
}

pub(crate) fn lock_user_vm() -> UserVmGuard {
    UserVmGuard::acquire()
}

impl Drop for UserVmGuard {
    fn drop(&mut self) {
        USER_VM_LOCK.store(false, Ordering::Release);
        if (self.saved_rflags & (1 << 9)) != 0 {
            unsafe { asm!("sti", options(nostack)); }
        }
    }
}

/// Kernel-side owner of one user PML4. It does not imply a CPL3 task exists or that this
/// address space may be entered from user mode (that remains M2-D).
#[derive(Debug)]
pub struct UserAddressSpace {
    root_phys: u64,
    master_phys: u64,
    destroyed: bool,
}

impl UserAddressSpace {
    pub fn create(
        alloc: &mut PhysFrameAllocator,
        master_phys: u64,
    ) -> Result<Self, PagingError> {
        let _guard = UserVmGuard::acquire();
        let mut access = HhdmTableAccess;
        let root_phys = create_user_pml4(&mut access, alloc, master_phys)?;
        Ok(Self {
            root_phys,
            master_phys: master_phys & PTE_ADDR_MASK,
            destroyed: false,
        })
    }

    #[inline]
    pub const fn root_phys(&self) -> u64 {
        self.root_phys
    }

    #[inline]
    pub const fn master_phys(&self) -> u64 {
        self.master_phys
    }

    /// Activate this address space. Only kernel-mode test harness code may call this in M2-C.
    pub unsafe fn activate(&self) {
        assert!(!self.destroyed, "cannot activate a destroyed user address space");
        let _guard = UserVmGuard::acquire();
        write_cr3(self.root_phys);
    }

    /// Return to the shared master page table before destruction.
    pub unsafe fn activate_master(&self) {
        let _guard = UserVmGuard::acquire();
        write_cr3(self.master_phys);
    }

    pub fn is_active(&self) -> bool {
        !self.destroyed && (read_cr3() & PTE_ADDR_MASK) == self.root_phys
    }

    pub fn map_page(
        &self,
        alloc: &mut PhysFrameAllocator,
        vaddr: u64,
        paddr: u64,
        leaf_flags: u64,
    ) -> Result<(), PagingError> {
        let _guard = UserVmGuard::acquire();
        if self.destroyed {
            return Err(PagingError::ActiveAddressSpace);
        }
        let active = read_cr3() & PTE_ADDR_MASK;
        if active != self.master_phys && active != self.root_phys {
            return Err(PagingError::ActiveAddressSpace);
        }
        let mut access = HhdmTableAccess;
        map_user_page(
            &mut access,
            alloc,
            self.master_phys,
            self.root_phys,
            vaddr,
            paddr,
            leaf_flags,
            invlpg,
        )
    }

    pub fn unmap_page(
        &self,
        alloc: &mut PhysFrameAllocator,
        vaddr: u64,
    ) -> Result<u64, PagingError> {
        let _guard = UserVmGuard::acquire();
        if self.destroyed {
            return Err(PagingError::ActiveAddressSpace);
        }
        let active = read_cr3() & PTE_ADDR_MASK;
        if active != self.master_phys && active != self.root_phys {
            return Err(PagingError::ActiveAddressSpace);
        }
        let mut access = HhdmTableAccess;
        unmap_user_page(
            &mut access,
            alloc,
            self.master_phys,
            self.root_phys,
            vaddr,
            invlpg,
        )
    }

    /// Public validating query; the critical section prevents a concurrent M2 mapping update.
    pub fn validate_buffer(
        &self,
        ptr: u64,
        len: usize,
        write_to_user: bool,
    ) -> Result<(), UserBufferError> {
        let _guard = UserVmGuard::acquire();
        self.validate_buffer_locked(ptr, len, write_to_user)
    }

    /// Caller must already hold lock_user_vm across validation and the subsequent copy.
    pub(crate) fn validate_buffer_locked(
        &self,
        ptr: u64,
        len: usize,
        write_to_user: bool,
    ) -> Result<(), UserBufferError> {
        if self.destroyed {
            return Err(UserBufferError::Unmapped);
        }
        let active = read_cr3() & PTE_ADDR_MASK;
        if active != self.master_phys && active != self.root_phys {
            return Err(UserBufferError::Unmapped);
        }
        let access = HhdmTableAccess;
        validate_user_buffer(&access, self.root_phys, ptr, len, write_to_user)
    }

    pub fn audit(
        &self,
        sections: &KernelSectionLayout,
        scratch: &mut AliasAuditScratch,
    ) -> Result<AliasAuditSummary, UserAddressSpaceAuditError> {
        let _guard = UserVmGuard::acquire();
        if self.destroyed {
            return Err(UserAddressSpaceAuditError::UpperHalfMismatch { pml4_index: 256 });
        }
        let access = HhdmTableAccess;
        audit_user_pml4(
            &access,
            self.root_phys,
            self.master_phys,
            sections,
            scratch,
        )
    }

    /// Destroy only after the CPU has returned to MASTER_PML4_PHYS. This method independently
    /// reads CR3; the lower-level pure helper cannot trust a caller-supplied active-root claim.
    pub fn destroy(&mut self, alloc: &mut PhysFrameAllocator) -> Result<(), PagingError> {
        if self.destroyed {
            return Err(PagingError::ActiveAddressSpace);
        }
        let active = read_cr3() & PTE_ADDR_MASK;
        if active != self.master_phys {
            return Err(PagingError::ActiveAddressSpace);
        }
        let _guard = UserVmGuard::acquire();
        let active_after_lock = read_cr3() & PTE_ADDR_MASK;
        if active_after_lock != self.master_phys {
            return Err(PagingError::ActiveAddressSpace);
        }
        let mut access = HhdmTableAccess;
        destroy_user_address_space(
            &mut access,
            alloc,
            self.root_phys,
            self.master_phys,
            active_after_lock,
            invlpg,
        )?;
        self.destroyed = true;
        Ok(())
    }
}

/// Invalidate one linear address in the currently active address space.
#[inline]
pub fn invlpg(vaddr: u64) {
    unsafe {
        asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
}
