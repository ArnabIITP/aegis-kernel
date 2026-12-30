//! Bare-metal M2-A Kernel Memory Subsystem:
//! - HHDM `PhysTableAccess` implementation
//! - Volatile physical frame scrubbing (`scrub_phys_frame`)
//! - CPU control-register & descriptor inspection helpers (`read_cr3`, `write_cr3`, `read_rsp`, `sgdt`, `sidt`)

use aegis_abi::layout::{phys_to_hhdm, PHYS_MAP_BASE};
use aegis_core::memory::{scrub_words_volatile, MemoryError, PhysFrame, PhysFrameAllocator};
use aegis_core::paging::PhysTableAccess;
use core::arch::asm;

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

/// Non-elidable volatile zeroization of a physical 4 KiB frame via its R+W+NX HHDM alias.
pub fn scrub_phys_frame(phys: u64) -> bool {
    let virt = match phys_to_hhdm(phys) {
        Some(v) => v,
        None => return false,
    };
    let words = unsafe { &mut *(virt as *mut [u64; 512]) };
    scrub_words_volatile(words)
}

/// Allocate a physical frame and scrub all 4,096 bytes with volatile writes before returning.
pub fn alloc_zeroed_frame(alloc: &mut PhysFrameAllocator) -> Result<PhysFrame, MemoryError> {
    let frame = alloc.allocate()?;
    if !scrub_phys_frame(frame.addr) {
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
