//! x86_64 4-Level Page Table Builder, HHDM Alias Enforcement & Global Cross-Alias W^X Audit (M2-A).
//!
//! Enforces M2_SPEC v0.2.2 Section 3.1:
//! - Kernel `.text`: `R+X` in kernel image, **`R+NX`** in HHDM.
//! - Kernel `.rodata`: `R+NX` in kernel image, **`R+NX`** in HHDM.
//! - Kernel `.data`/`.bss`: `R+W+NX` in both kernel image and HHDM.
//! - Kernel `.boot`: unmapped in low half (`PML4[0..255] == 0`), **`R+NX`** in HHDM.
//! - Global alias audit walks EVERY present leaf mapping (4 KiB and 2 MiB) across all 512 PML4
//!   entries and proves NO physical frame has both a writable alias and an executable alias.

use crate::arch_desc::{sanitize_sysret_rflags, SyscallFrame};
use crate::memory::{PhysFrameAllocator, PhysRange, MAX_MANAGED_FRAMES, MAX_MANAGED_PHYS};
use aegis_abi::layout::{
    align_down_4k, align_up_4k, HUGE_PAGE_SIZE, KERNEL_STACK_BASE, KERNEL_STACK_SIZE,
    KERNEL_STACK_STRIDE, KERNEL_VIRT_OFFSET, MAX_USER_COPY, PAGE_SIZE, PHYS_MAP_BASE,
    PHYS_MAP_MAX_PHYS, StackAllocation, USER_MAX_ADDR, USER_MIN_ADDR,
    USER_RESERVED_GAP_END, USER_RESERVED_GAP_START, USER_STACK_GUARD_BASE,
};

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_HUGE: u64 = 1 << 7; // PS in directories; PAT in 4 KiB leaf PTEs
pub const PTE_PAT_4K: u64 = 1 << 7;
pub const PTE_PAT_LARGE: u64 = 1 << 12;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;
pub const PTE_ACCESSED: u64 = 1 << 5;
pub const PTE_DIRTY: u64 = 1 << 6;
pub const PTE_GLOBAL: u64 = 1 << 8;
pub const PTE_2M_ADDR_MASK: u64 = PTE_ADDR_MASK & !(HUGE_PAGE_SIZE - 1);
pub const PTE_1G_ADDR_MASK: u64 = PTE_ADDR_MASK & !((1u64 << 30) - 1);
pub const PTE_NX: u64 = 1 << 63;
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    OutOfMemory,
    UnalignedAddress,
    AlreadyMapped,
    WritableAndExecutableRejected,
    HugePageConflict,
    InvalidUserAddress,
    FrameNotAllocated,
    FrameNotUserEligible,
    FrameAlreadyMapped,
    UserMappingInvariant,
    InvalidHhdmAlias,
    UnsupportedHugePage,
    ActiveAddressSpace,
    NotMapped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasAuditError {
    LowHalfNotEmpty { pml4_index: usize },
    WritableAndExecutableAlias { phys: u64 },
    RodataWritableOrExecutable { phys: u64 },
    TextNotExecutable { phys: u64 },
    UserAccessibleKernelPage { virt: u64 },
    StackGuardMapped { virt: u64 },
    StackUsableUnmapped { virt: u64 },
}

#[derive(Debug, Clone, Copy)]
pub struct KernelSectionLayout {
    pub boot_phys: PhysRange,
    pub text_phys: PhysRange,
    pub rodata_phys: PhysRange,
    pub data_bss_phys: PhysRange,
    pub full_kernel_phys: PhysRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AliasAuditSummary {
    pub audited_4k_pages: usize,
    pub audited_2m_pages: usize,
    pub executable_frames: usize,
    pub writable_frames: usize,
}

/// Abstracts reading/writing 4 KiB page-table frames so the exact same paging code
/// runs both in bare-metal Ring 0 (via HHDM) and in host unit tests (via mock RAM).
pub trait PhysTableAccess {
    fn table_entries(&self, table_phys: u64) -> &[u64; 512];
    fn table_entries_mut(&mut self, table_phys: u64) -> &mut [u64; 512];
    fn zero_frame(&mut self, frame_phys: u64);
}

#[inline]
pub const fn pml4_index(vaddr: u64) -> usize {
    ((vaddr >> 39) & 0x1FF) as usize
}

#[inline]
pub const fn pdpt_index(vaddr: u64) -> usize {
    ((vaddr >> 30) & 0x1FF) as usize
}

#[inline]
pub const fn pd_index(vaddr: u64) -> usize {
    ((vaddr >> 21) & 0x1FF) as usize
}

#[inline]
pub const fn pt_index(vaddr: u64) -> usize {
    ((vaddr >> 12) & 0x1FF) as usize
}

fn ensure_next_table<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    table_phys: u64,
    idx: usize,
    dir_flags: u64,
) -> Result<u64, PagingError> {
    let entry = access.table_entries(table_phys)[idx];
    if (entry & PTE_PRESENT) != 0 {
        if (entry & PTE_HUGE) != 0 {
            return Err(PagingError::HugePageConflict);
        }
        return Ok(entry & PTE_ADDR_MASK);
    }
    let frame = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
    access.zero_frame(frame.addr);
    access.table_entries_mut(table_phys)[idx] = frame.addr | PTE_PRESENT | dir_flags;
    Ok(frame.addr)
}

/// Map a single 4 KiB page. Strictly rejects `WRITABLE && !NX` (W^X).
pub fn map_4k<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    leaf_flags: u64,
) -> Result<(), PagingError> {
    if !vaddr.is_multiple_of(PAGE_SIZE) || !paddr.is_multiple_of(PAGE_SIZE) {
        return Err(PagingError::UnalignedAddress);
    }
    let writable = (leaf_flags & PTE_WRITABLE) != 0;
    let executable = (leaf_flags & PTE_NX) == 0;
    if writable && executable {
        return Err(PagingError::WritableAndExecutableRejected);
    }
    let dir_flags = PTE_WRITABLE | (leaf_flags & PTE_USER);
    let pdpt = ensure_next_table(access, alloc, pml4_phys, pml4_index(vaddr), dir_flags)?;
    let pd = ensure_next_table(access, alloc, pdpt, pdpt_index(vaddr), dir_flags)?;
    let pt = ensure_next_table(access, alloc, pd, pd_index(vaddr), dir_flags)?;
    let slot = &mut access.table_entries_mut(pt)[pt_index(vaddr)];
    if (*slot & PTE_PRESENT) != 0 {
        return Err(PagingError::AlreadyMapped);
    }
    *slot = paddr | PTE_PRESENT | leaf_flags;
    Ok(())
}

/// Map a single 2 MiB huge page. Strictly rejects `WRITABLE && !NX` (W^X).
pub fn map_2m<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    leaf_flags: u64,
) -> Result<(), PagingError> {
    if !vaddr.is_multiple_of(HUGE_PAGE_SIZE) || !paddr.is_multiple_of(HUGE_PAGE_SIZE) {
        return Err(PagingError::UnalignedAddress);
    }
    let writable = (leaf_flags & PTE_WRITABLE) != 0;
    let executable = (leaf_flags & PTE_NX) == 0;
    if writable && executable {
        return Err(PagingError::WritableAndExecutableRejected);
    }
    let dir_flags = PTE_WRITABLE | (leaf_flags & PTE_USER);
    let pdpt = ensure_next_table(access, alloc, pml4_phys, pml4_index(vaddr), dir_flags)?;
    let pd = ensure_next_table(access, alloc, pdpt, pdpt_index(vaddr), dir_flags)?;
    let slot = &mut access.table_entries_mut(pd)[pd_index(vaddr)];
    if (*slot & PTE_PRESENT) != 0 {
        return Err(PagingError::AlreadyMapped);
    }
    *slot = paddr | PTE_PRESENT | PTE_HUGE | leaf_flags;
    Ok(())
}

/// Query effective mapping flags for a virtual address (if present).
pub fn lookup_effective<A: PhysTableAccess>(
    access: &A,
    pml4_phys: u64,
    vaddr: u64,
) -> Option<(u64, bool, bool, bool)> {
    let e4 = access.table_entries(pml4_phys)[pml4_index(vaddr)];
    if (e4 & PTE_PRESENT) == 0 {
        return None;
    }
    let e3 = access.table_entries(e4 & PTE_ADDR_MASK)[pdpt_index(vaddr)];
    if (e3 & PTE_PRESENT) == 0 {
        return None;
    }
    if (e3 & PTE_HUGE) != 0 {
        let phys = (e3 & PTE_1G_ADDR_MASK) + (vaddr & 0x3FFF_FFFF);
        let w = (e4 & e3 & PTE_WRITABLE) != 0;
        let u = (e4 & e3 & PTE_USER) != 0;
        let x = ((e4 | e3) & PTE_NX) == 0;
        return Some((phys, w, x, u));
    }
    let e2 = access.table_entries(e3 & PTE_ADDR_MASK)[pd_index(vaddr)];
    if (e2 & PTE_PRESENT) == 0 {
        return None;
    }
    if (e2 & PTE_HUGE) != 0 {
        let phys = (e2 & PTE_2M_ADDR_MASK) + (vaddr & 0x1F_FFFF);
        let w = (e4 & e3 & e2 & PTE_WRITABLE) != 0;
        let u = (e4 & e3 & e2 & PTE_USER) != 0;
        let x = ((e4 | e3 | e2) & PTE_NX) == 0;
        return Some((phys, w, x, u));
    }
    let e1 = access.table_entries(e2 & PTE_ADDR_MASK)[pt_index(vaddr)];
    if (e1 & PTE_PRESENT) == 0 {
        return None;
    }
    let phys = (e1 & PTE_ADDR_MASK) + (vaddr & 0xFFF);
    let w = (e4 & e3 & e2 & e1 & PTE_WRITABLE) != 0;
    let u = (e4 & e3 & e2 & e1 & PTE_USER) != 0;
    let x = ((e4 | e3 | e2 | e1) & PTE_NX) == 0;
    Some((phys, w, x, u))
}

/// Build the final M2-A master kernel PML4:
/// - `PML4[0..255]` completely zeroed (low identity map removed).
/// - Pre-allocated PDPTs for `PML4[256..511]` (when sufficient free frames exist).
/// - HHDM at `PHYS_MAP_BASE` up to `hhdm_phys_limit` (clamped to `PHYS_MAP_MAX_PHYS`),
///   mapping kernel `.boot`, `.text`, and `.rodata` physical frames as **`R+NX`** (4 KiB PTEs),
///   and `.data`/`.bss` + general RAM as `R+W+NX`.
/// - Higher-half kernel image at `KERNEL_VIRT_OFFSET`: `.text` `R+X`, `.rodata` `R+NX`,
///   `.data`/`.bss` `R+W+NX` (all 4 KiB PTEs, `USER=0`).
/// - Guard-paged runtime boot stack at `KERNEL_STACK_BASE` (4 KiB unmapped guard + 16 KiB `R+W+NX`).
pub fn build_master_kernel_pml4<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    sections: &KernelSectionLayout,
    hhdm_phys_limit: u64,
    prealloc_upper_pdpts: bool,
) -> Result<(u64, StackAllocation), PagingError> {
    let pml4_frame = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
    let pml4_phys = pml4_frame.addr;
    access.zero_frame(pml4_phys);

    if prealloc_upper_pdpts {
        for idx in 256..512 {
            let _ = ensure_next_table(access, alloc, pml4_phys, idx, PTE_WRITABLE)?;
        }
    }

    // 1. Map Higher-Half Direct Map (PHYS_MAP_BASE) with strict cross-alias RO+NX on .boot/.text/.rodata
    let clamped_limit = align_up_4k(hhdm_phys_limit.min(PHYS_MAP_MAX_PHYS).min(MAX_MANAGED_PHYS))
        .unwrap_or(MAX_MANAGED_PHYS);
    let mut phys = 0u64;
    while phys < clamped_limit {
        let block_end = phys.saturating_add(HUGE_PAGE_SIZE).min(clamped_limit);
        let block_range = PhysRange::new(phys, block_end);
        let can_use_2m = phys.is_multiple_of(HUGE_PAGE_SIZE)
            && (block_end - phys) == HUGE_PAGE_SIZE
            && !block_range.overlaps(sections.full_kernel_phys);

        if can_use_2m {
            map_2m(
                access,
                alloc,
                pml4_phys,
                PHYS_MAP_BASE + phys,
                phys,
                PTE_WRITABLE | PTE_NX,
            )?;
            phys += HUGE_PAGE_SIZE;
        } else {
            let mut p4 = phys;
            while p4 < block_end {
                let pr = PhysRange::new(p4, p4 + PAGE_SIZE);
                let is_ro_alias = pr.overlaps(sections.boot_phys)
                    || pr.overlaps(sections.text_phys)
                    || pr.overlaps(sections.rodata_phys);
                let flags = if is_ro_alias {
                    PTE_NX // Read-Only + NX (never writable!)
                } else {
                    PTE_WRITABLE | PTE_NX // Read-Write + NX
                };
                map_4k(access, alloc, pml4_phys, PHYS_MAP_BASE + p4, p4, flags)?;
                p4 += PAGE_SIZE;
            }
            phys = block_end;
        }
    }

    // 2. Map higher-half kernel image sections at KERNEL_VIRT_OFFSET (4 KiB W^X, USER=0)
    let mut map_kernel_span = |span: PhysRange, flags: u64| -> Result<(), PagingError> {
        let mut p = align_down_4k(span.start);
        let end = align_up_4k(span.end).unwrap_or(span.end);
        while p < end {
            map_4k(access, alloc, pml4_phys, KERNEL_VIRT_OFFSET + p, p, flags)?;
            p += PAGE_SIZE;
        }
        Ok(())
    };
    map_kernel_span(sections.text_phys, 0)?; // R+X, USER=0
    map_kernel_span(sections.rodata_phys, PTE_NX)?; // R+NX, USER=0
    map_kernel_span(sections.data_bss_phys, PTE_WRITABLE | PTE_NX)?; // R+W+NX, USER=0

    // 3. Allocate and map guard-paged runtime kernel stack at KERNEL_STACK_BASE
    let stack = StackAllocation::new(KERNEL_STACK_BASE, KERNEL_STACK_SIZE);
    let mut v = stack.usable_bottom;
    while v < stack.top {
        let f = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
        access.zero_frame(f.addr);
        map_4k(access, alloc, pml4_phys, v, f.addr, PTE_WRITABLE | PTE_NX)?;
        v += PAGE_SIZE;
    }

    Ok((pml4_phys, stack))
}


/// Allocate and map an additional guard-paged kernel stack at `KERNEL_STACK_BASE + slot * KERNEL_STACK_STRIDE`.
/// Slot 0 is the M2-A boot stack (already mapped by `build_master_kernel_pml4`) and MUST NOT be re-allocated.
pub fn allocate_kernel_stack_slot<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    pml4_phys: u64,
    slot: u64,
) -> Result<StackAllocation, PagingError> {
    if slot == 0 {
        return Err(PagingError::AlreadyMapped);
    }
    let guard_base = KERNEL_STACK_BASE + slot * KERNEL_STACK_STRIDE;
    let stack = StackAllocation::new(guard_base, KERNEL_STACK_SIZE);
    let mut v = stack.usable_bottom;
    while v < stack.top {
        let f = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
        access.zero_frame(f.addr);
        map_4k(access, alloc, pml4_phys, v, f.addr, PTE_WRITABLE | PTE_NX)?;
        v += PAGE_SIZE;
    }
    Ok(stack)
}

/// Verify a guard-paged kernel stack has an unmapped 4 KiB guard page and R+W+NX (`USER=0`) usable pages.
pub fn audit_kernel_stack<A: PhysTableAccess>(
    access: &A,
    pml4_phys: u64,
    stack: &StackAllocation,
) -> Result<(), AliasAuditError> {
    if lookup_effective(access, pml4_phys, stack.guard_base).is_some() {
        return Err(AliasAuditError::StackGuardMapped {
            virt: stack.guard_base,
        });
    }
    let mut sv = stack.usable_bottom;
    while sv < stack.top {
        match lookup_effective(access, pml4_phys, sv) {
            Some((_, true, false, false)) => {}
            _ => return Err(AliasAuditError::StackUsableUnmapped { virt: sv }),
        }
        sv += PAGE_SIZE;
    }
    Ok(())
}

/// Bitset scratch buffer for zero-allocation `no_std` global physical-frame W^X auditing.
pub struct AliasAuditScratch {
    pub seen_writable: [u64; MAX_MANAGED_FRAMES / 64],
    pub seen_executable: [u64; MAX_MANAGED_FRAMES / 64],
}

impl Default for AliasAuditScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl AliasAuditScratch {
    pub const fn new() -> Self {
        Self {
            seen_writable: [0u64; MAX_MANAGED_FRAMES / 64],
            seen_executable: [0u64; MAX_MANAGED_FRAMES / 64],
        }
    }

    fn reset(&mut self) {
        self.seen_writable.fill(0);
        self.seen_executable.fill(0);
    }

    fn mark_frame(&mut self, phys: u64, writable: bool, executable: bool) {
        if phys >= MAX_MANAGED_PHYS {
            return;
        }
        let idx = (phys / PAGE_SIZE) as usize;
        let word = idx / 64;
        let mask = 1u64 << (idx % 64);
        if writable {
            self.seen_writable[word] |= mask;
        }
        if executable {
            self.seen_executable[word] |= mask;
        }
    }

    fn mark_2m(&mut self, phys_base: u64, writable: bool, executable: bool) {
        if phys_base >= MAX_MANAGED_PHYS {
            return;
        }
        let start_idx = (phys_base / PAGE_SIZE) as usize;
        let start_word = start_idx / 64;
        // 512 frames = 8 full u64 words (since 2 MiB is always 64-frame aligned)
        for w in start_word..(start_word + 8).min(self.seen_writable.len()) {
            if writable {
                self.seen_writable[w] = !0u64;
            }
            if executable {
                self.seen_executable[w] = !0u64;
            }
        }
    }
}

fn canonical_vaddr(i4: usize, i3: usize, i2: usize, i1: usize) -> u64 {
    let raw = ((i4 as u64) << 39) | ((i3 as u64) << 30) | ((i2 as u64) << 21) | ((i1 as u64) << 12);
    if (i4 & 0x100) != 0 {
        raw | 0xFFFF_0000_0000_0000
    } else {
        raw
    }
}

/// Global physical-frame W^X and M2-A invariants audit over a live or mock 4-level PML4.
pub fn audit_master_pml4<A: PhysTableAccess>(
    access: &A,
    pml4_phys: u64,
    sections: &KernelSectionLayout,
    stack: &StackAllocation,
    scratch: &mut AliasAuditScratch,
) -> Result<AliasAuditSummary, AliasAuditError> {
    scratch.reset();

    let pml4 = access.table_entries(pml4_phys);

    // 1. Assert low half PML4[0..255] is completely unmapped
    for (i4, &e4) in pml4.iter().enumerate().take(256) {
        if e4 != 0 {
            return Err(AliasAuditError::LowHalfNotEmpty { pml4_index: i4 });
        }
    }

    let mut audited_4k = 0usize;
    let mut audited_2m = 0usize;

    // 2. Walk every PRESENT entry in PML4[0..512]
    for (i4, &e4) in pml4.iter().enumerate() {
        if (e4 & PTE_PRESENT) == 0 {
            continue;
        }
        let pdpt = access.table_entries(e4 & PTE_ADDR_MASK);
        for (i3, &e3) in pdpt.iter().enumerate() {
            if (e3 & PTE_PRESENT) == 0 {
                continue;
            }
            if (e3 & PTE_HUGE) != 0 {
                // 1 GiB page (not expected in final master PML4, but audit defensively)
                let w = (e4 & e3 & PTE_WRITABLE) != 0;
                let x = ((e4 | e3) & PTE_NX) == 0;
                let u = (e4 & e3 & PTE_USER) != 0;
                if u {
                    return Err(AliasAuditError::UserAccessibleKernelPage {
                        virt: canonical_vaddr(i4, i3, 0, 0),
                    });
                }
                let base = e3 & PTE_ADDR_MASK;
                let mut off = 0u64;
                while off < (1024 * 1024 * 1024) && base + off < MAX_MANAGED_PHYS {
                    scratch.mark_2m(base + off, w, x);
                    off += HUGE_PAGE_SIZE;
                }
                continue;
            }
            let pd = access.table_entries(e3 & PTE_ADDR_MASK);
            for (i2, &e2) in pd.iter().enumerate() {
                if (e2 & PTE_PRESENT) == 0 {
                    continue;
                }
                if (e2 & PTE_HUGE) != 0 {
                    let w = (e4 & e3 & e2 & PTE_WRITABLE) != 0;
                    let x = ((e4 | e3 | e2) & PTE_NX) == 0;
                    let u = (e4 & e3 & e2 & PTE_USER) != 0;
                    if u {
                        return Err(AliasAuditError::UserAccessibleKernelPage {
                            virt: canonical_vaddr(i4, i3, i2, 0),
                        });
                    }
                    scratch.mark_2m(e2 & PTE_2M_ADDR_MASK, w, x);
                    audited_2m += 1;
                    continue;
                }
                let pt = access.table_entries(e2 & PTE_ADDR_MASK);
                for (i1, &e1) in pt.iter().enumerate() {
                    if (e1 & PTE_PRESENT) == 0 {
                        continue;
                    }
                    let w = (e4 & e3 & e2 & e1 & PTE_WRITABLE) != 0;
                    let x = ((e4 | e3 | e2 | e1) & PTE_NX) == 0;
                    let u = (e4 & e3 & e2 & e1 & PTE_USER) != 0;
                    if u {
                        return Err(AliasAuditError::UserAccessibleKernelPage {
                            virt: canonical_vaddr(i4, i3, i2, i1),
                        });
                    }
                    scratch.mark_frame(e1 & PTE_ADDR_MASK, w, x);
                    audited_4k += 1;
                }
            }
        }
    }

    // 3. Global W^X invariant: NO physical frame has both a writable alias and an executable alias
    let mut exec_frames = 0usize;
    let mut write_frames = 0usize;
    for w_idx in 0..scratch.seen_writable.len() {
        let w = scratch.seen_writable[w_idx];
        let x = scratch.seen_executable[w_idx];
        let both = w & x;
        if both != 0 {
            let bit = both.trailing_zeros() as usize;
            let phys = ((w_idx * 64 + bit) as u64) * PAGE_SIZE;
            return Err(AliasAuditError::WritableAndExecutableAlias { phys });
        }
        exec_frames += x.count_ones() as usize;
        write_frames += w.count_ones() as usize;
    }

    // 4. Verify kernel .text frames are executable (and already guaranteed non-writable above)
    let mut p = align_down_4k(sections.text_phys.start);
    let t_end = align_up_4k(sections.text_phys.end).unwrap_or(sections.text_phys.end);
    while p < t_end {
        let idx = (p / PAGE_SIZE) as usize;
        if (scratch.seen_executable[idx / 64] & (1u64 << (idx % 64))) == 0 {
            return Err(AliasAuditError::TextNotExecutable { phys: p });
        }
        p += PAGE_SIZE;
    }

    // 5. Verify kernel .rodata frames are neither writable nor executable across ALL aliases
    let mut rp = align_down_4k(sections.rodata_phys.start);
    let r_end = align_up_4k(sections.rodata_phys.end).unwrap_or(sections.rodata_phys.end);
    while rp < r_end {
        let idx = (rp / PAGE_SIZE) as usize;
        let mask = 1u64 << (idx % 64);
        if (scratch.seen_writable[idx / 64] & mask) != 0
            || (scratch.seen_executable[idx / 64] & mask) != 0
        {
            return Err(AliasAuditError::RodataWritableOrExecutable { phys: rp });
        }
        rp += PAGE_SIZE;
    }

    // 6. Verify guard-paged kernel stack: guard unmapped, usable pages mapped R+W+NX
    if lookup_effective(access, pml4_phys, stack.guard_base).is_some() {
        return Err(AliasAuditError::StackGuardMapped {
            virt: stack.guard_base,
        });
    }
    let mut sv = stack.usable_bottom;
    while sv < stack.top {
        match lookup_effective(access, pml4_phys, sv) {
            Some((_, true, false, false)) => {}
            _ => return Err(AliasAuditError::StackUsableUnmapped { virt: sv }),
        }
        sv += PAGE_SIZE;
    }

    Ok(AliasAuditSummary {
        audited_4k_pages: audited_4k,
        audited_2m_pages: audited_2m,
        executable_frames: exec_frames,
        writable_frames: write_frames,
    })
}


// -----------------------------------------------------------------------------
// M2-C: per-process user address spaces, shared-HHDM alias transitions,
// user-buffer validation, and cross-address-space auditing.
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserBufferError {
    TooLarge,
    AddressOverflow,
    OutsideUserRange,
    Unmapped,
    NotUserAccessible,
    ReadOnlyDestination,
    UnsupportedHugePage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAddressSpaceAuditError {
    UpperHalfMismatch { pml4_index: usize },
    UpperHalfUserAccessible { virt: u64 },
    UserAddressOutsideRange { virt: u64 },
    SupervisorMapping { virt: u64 },
    WritableAndExecutableMapping { virt: u64 },
    UnsupportedUserHugePage { virt: u64 },
    WritableAndExecutableAlias { phys: u64 },
    RodataWritableOrExecutable { phys: u64 },
    KernelTextNotExecutable { phys: u64 },
}

#[derive(Clone, Copy)]
struct NewUserTable {
    parent_phys: u64,
    parent_index: usize,
    frame_phys: u64,
}

impl NewUserTable {
    const EMPTY: Self = Self {
        parent_phys: 0,
        parent_index: 0,
        frame_phys: 0,
    };
}

fn rollback_user_tables<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    created: &mut [NewUserTable; 3],
    count: &mut usize,
) {
    while *count != 0 {
        *count -= 1;
        let link = created[*count];
        access.table_entries_mut(link.parent_phys)[link.parent_index] = 0;
        access.zero_frame(link.frame_phys);
        let _ = alloc.deallocate(link.frame_phys);
    }
}

fn ensure_user_next_table<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    parent_phys: u64,
    index: usize,
    created: &mut [NewUserTable; 3],
    count: &mut usize,
) -> Result<u64, PagingError> {
    let entry = access.table_entries(parent_phys)[index];
    if (entry & PTE_PRESENT) != 0 {
        if (entry & PTE_HUGE) != 0 {
            return Err(PagingError::HugePageConflict);
        }
        // Never promote an existing supervisor/read-only subtree into a user-writable one.
        if (entry & PTE_USER) == 0 || (entry & PTE_WRITABLE) == 0 {
            return Err(PagingError::UserMappingInvariant);
        }
        return Ok(entry & PTE_ADDR_MASK);
    }

    if *count >= created.len() {
        return Err(PagingError::OutOfMemory);
    }
    let frame = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
    access.zero_frame(frame.addr);
    access.table_entries_mut(parent_phys)[index] =
        frame.addr | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    created[*count] = NewUserTable {
        parent_phys,
        parent_index: index,
        frame_phys: frame.addr,
    };
    *count += 1;
    Ok(frame.addr)
}

/// Returns the 4 KiB PTE location and value, rejecting 1 GiB/2 MiB user leaves.
fn user_leaf_entry<A: PhysTableAccess>(
    access: &A,
    pml4_phys: u64,
    vaddr: u64,
) -> Result<(u64, usize, u64, u64, u64), PagingError> {
    let e4 = access.table_entries(pml4_phys)[pml4_index(vaddr)];
    if (e4 & PTE_PRESENT) == 0 {
        return Err(PagingError::NotMapped);
    }
    if (e4 & PTE_HUGE) != 0 {
        return Err(PagingError::UnsupportedHugePage);
    }
    let pdpt_phys = e4 & PTE_ADDR_MASK;
    let e3 = access.table_entries(pdpt_phys)[pdpt_index(vaddr)];
    if (e3 & PTE_PRESENT) == 0 {
        return Err(PagingError::NotMapped);
    }
    if (e3 & PTE_HUGE) != 0 {
        return Err(PagingError::UnsupportedHugePage);
    }
    let pd_phys = e3 & PTE_ADDR_MASK;
    let e2 = access.table_entries(pd_phys)[pd_index(vaddr)];
    if (e2 & PTE_PRESENT) == 0 {
        return Err(PagingError::NotMapped);
    }
    if (e2 & PTE_HUGE) != 0 {
        return Err(PagingError::UnsupportedHugePage);
    }
    let pt_phys = e2 & PTE_ADDR_MASK;
    let index = pt_index(vaddr);
    let e1 = access.table_entries(pt_phys)[index];
    if (e1 & PTE_PRESENT) == 0 {
        return Err(PagingError::NotMapped);
    }
    Ok((pt_phys, index, e1, e4, e3 & e2))
}

#[inline]
fn user_page_allowed(page: u64) -> bool {
    if !page.is_multiple_of(PAGE_SIZE) || page < USER_MIN_ADDR {
        return false;
    }
    let Some(end) = page.checked_add(PAGE_SIZE) else {
        return false;
    };
    let last = end - 1;
    if last > USER_MAX_ADDR {
        return false;
    }
    // M2 keeps the declared future-mmap gap and initial stack guard unmapped.
    if page <= USER_RESERVED_GAP_END && end > USER_RESERVED_GAP_START {
        return false;
    }
    if page == USER_STACK_GUARD_BASE {
        return false;
    }
    true
}

/// Create a process PML4 with a zeroed low half and an exact copy of the master upper half.
/// Upper-half page tables remain shared; only PML4[0..255] is private to this address space.
pub fn create_user_pml4<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
) -> Result<u64, PagingError> {
    for index in 256..512 {
        if (access.table_entries(master_pml4_phys)[index] & PTE_USER) != 0 {
            return Err(PagingError::UserMappingInvariant);
        }
    }
    let frame = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
    access.zero_frame(frame.addr);
    for index in 256..512 {
        let entry = access.table_entries(master_pml4_phys)[index];
        access.table_entries_mut(frame.addr)[index] = entry;
    }
    Ok(frame.addr)
}

fn split_hhdm_1g<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    pdpt_phys: u64,
    pdpt_index_value: usize,
    old_entry: u64,
    invalidate: &mut impl FnMut(u64),
) -> Result<u64, PagingError> {
    if (old_entry & PTE_USER) != 0 {
        return Err(PagingError::InvalidHhdmAlias);
    }
    let pd_frame = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
    access.zero_frame(pd_frame.addr);
    let base = old_entry & PTE_1G_ADDR_MASK;
    let mut flags = old_entry & !(PTE_ADDR_MASK | PTE_HUGE);
    if (old_entry & PTE_PAT_LARGE) != 0 {
        flags |= PTE_PAT_LARGE;
    }
    for index in 0..512 {
        access.table_entries_mut(pd_frame.addr)[index] =
            (base + (index as u64) * HUGE_PAGE_SIZE) | flags | PTE_HUGE;
    }
    let dir_flags = PTE_PRESENT
        | PTE_WRITABLE
        | (old_entry & (PTE_PWT | PTE_PCD | PTE_ACCESSED | PTE_NX));
    access.table_entries_mut(pdpt_phys)[pdpt_index_value] = pd_frame.addr | dir_flags;
    invalidate(PHYS_MAP_BASE + (base & !((1u64 << 30) - 1)));
    Ok(pd_frame.addr)
}

/// Downgrade one physical frame's shared HHDM alias to R+NX. A huge mapping is split by
/// populating the replacement page table completely (including the target RO+NX PTE) before
/// publishing the parent entry. The callback issues INVLPG in the currently active CR3.
fn downgrade_hhdm_alias<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    phys: u64,
    invalidate: &mut impl FnMut(u64),
) -> Result<(), PagingError> {
    if !phys.is_multiple_of(PAGE_SIZE) || phys >= PHYS_MAP_MAX_PHYS {
        return Err(PagingError::UnalignedAddress);
    }
    let hhdm = PHYS_MAP_BASE + phys;
    let e4 = access.table_entries(master_pml4_phys)[pml4_index(hhdm)];
    if (e4 & PTE_PRESENT) == 0 || (e4 & PTE_USER) != 0 || (e4 & PTE_HUGE) != 0 {
        return Err(PagingError::InvalidHhdmAlias);
    }
    let pdpt_phys = e4 & PTE_ADDR_MASK;
    let mut e3 = access.table_entries(pdpt_phys)[pdpt_index(hhdm)];
    if (e3 & PTE_PRESENT) == 0 || (e3 & PTE_USER) != 0 {
        return Err(PagingError::InvalidHhdmAlias);
    }
    if (e3 & PTE_HUGE) != 0 {
        let pd_phys = split_hhdm_1g(
            access,
            alloc,
            pdpt_phys,
            pdpt_index(hhdm),
            e3,
            invalidate,
        )?;
        e3 = pd_phys | PTE_PRESENT | PTE_WRITABLE;
    }
    let pd_phys = e3 & PTE_ADDR_MASK;
    let pd_index_value = pd_index(hhdm);
    let e2 = access.table_entries(pd_phys)[pd_index_value];
    if (e2 & PTE_PRESENT) == 0 || (e2 & PTE_USER) != 0 {
        return Err(PagingError::InvalidHhdmAlias);
    }

    if (e2 & PTE_HUGE) != 0 {
        // Allocator-owned general RAM must have had a writable, NX HHDM alias.
        if (e2 & PTE_WRITABLE) == 0 || (e2 & PTE_NX) == 0 {
            return Err(PagingError::InvalidHhdmAlias);
        }
        let pt_frame = alloc.allocate().map_err(|_| PagingError::OutOfMemory)?;
        access.zero_frame(pt_frame.addr);
        let base = e2 & PTE_2M_ADDR_MASK;
        let mut common_flags = e2 & !(PTE_ADDR_MASK | PTE_HUGE);
        if (e2 & PTE_PAT_LARGE) != 0 {
            common_flags |= PTE_PAT_4K;
        }
        for index in 0..512 {
            let page_phys = base + (index as u64) * PAGE_SIZE;
            let mut flags = common_flags;
            if page_phys == phys {
                flags &= !(PTE_WRITABLE | PTE_USER);
                flags |= PTE_PRESENT | PTE_NX;
            }
            access.table_entries_mut(pt_frame.addr)[index] = page_phys | flags;
        }
        let dir_flags = PTE_PRESENT
            | PTE_WRITABLE
            | (e2 & (PTE_PWT | PTE_PCD | PTE_ACCESSED | PTE_NX));
        access.table_entries_mut(pd_phys)[pd_index_value] = pt_frame.addr | dir_flags;
        invalidate(PHYS_MAP_BASE + (phys & !(HUGE_PAGE_SIZE - 1)));
        invalidate(hhdm);
        return Ok(());
    }

    let pt_phys = e2 & PTE_ADDR_MASK;
    let index = pt_index(hhdm);
    let old_pte = access.table_entries(pt_phys)[index];
    if (old_pte & PTE_PRESENT) == 0
        || (old_pte & PTE_ADDR_MASK) != phys
        || (old_pte & PTE_WRITABLE) == 0
        || (old_pte & PTE_NX) == 0
    {
        return Err(PagingError::InvalidHhdmAlias);
    }
    let new_pte = (old_pte & !(PTE_WRITABLE | PTE_USER)) | PTE_PRESENT | PTE_NX;
    access.table_entries_mut(pt_phys)[index] = new_pte;
    invalidate(hhdm);
    Ok(())
}

fn restore_hhdm_alias<A: PhysTableAccess>(
    access: &mut A,
    master_pml4_phys: u64,
    phys: u64,
    invalidate: &mut impl FnMut(u64),
) -> Result<(), PagingError> {
    let hhdm = PHYS_MAP_BASE + phys;
    let e4 = access.table_entries(master_pml4_phys)[pml4_index(hhdm)];
    if (e4 & PTE_PRESENT) == 0 || (e4 & (PTE_USER | PTE_HUGE)) != 0 {
        return Err(PagingError::InvalidHhdmAlias);
    }
    let pdpt_phys = e4 & PTE_ADDR_MASK;
    let e3 = access.table_entries(pdpt_phys)[pdpt_index(hhdm)];
    if (e3 & PTE_PRESENT) == 0 || (e3 & (PTE_USER | PTE_HUGE)) != 0 {
        return Err(PagingError::InvalidHhdmAlias);
    }
    let pd_phys = e3 & PTE_ADDR_MASK;
    let e2 = access.table_entries(pd_phys)[pd_index(hhdm)];
    if (e2 & PTE_PRESENT) == 0 || (e2 & (PTE_USER | PTE_HUGE)) != 0 {
        return Err(PagingError::InvalidHhdmAlias);
    }
    let pt_phys = e2 & PTE_ADDR_MASK;
    let index = pt_index(hhdm);
    let old_pte = access.table_entries(pt_phys)[index];
    if (old_pte & PTE_PRESENT) == 0
        || (old_pte & PTE_ADDR_MASK) != phys
        || (old_pte & PTE_WRITABLE) != 0
        || (old_pte & PTE_NX) == 0
    {
        return Err(PagingError::InvalidHhdmAlias);
    }
    let new_pte = (old_pte & !PTE_USER) | PTE_PRESENT | PTE_WRITABLE | PTE_NX;
    access.table_entries_mut(pt_phys)[index] = new_pte;
    invalidate(hhdm);
    Ok(())
}

#[allow(clippy::too_many_arguments)] // explicit roots, address, flags, and invalidation callback are architectural inputs
pub fn map_user_page<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    user_pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    leaf_flags: u64,
    mut invalidate: impl FnMut(u64),
) -> Result<(), PagingError> {
    if !vaddr.is_multiple_of(PAGE_SIZE) || !paddr.is_multiple_of(PAGE_SIZE) {
        return Err(PagingError::UnalignedAddress);
    }
    if (user_pml4_phys & PTE_ADDR_MASK) == (master_pml4_phys & PTE_ADDR_MASK) {
        return Err(PagingError::UserMappingInvariant);
    }
    if !user_page_allowed(vaddr)
        || (leaf_flags & PTE_USER) == 0
        || (leaf_flags & !(PTE_USER | PTE_WRITABLE | PTE_NX)) != 0
    {
        return Err(PagingError::InvalidUserAddress);
    }
    for index in 256..512 {
        if access.table_entries(user_pml4_phys)[index]
            != access.table_entries(master_pml4_phys)[index]
        {
            return Err(PagingError::UserMappingInvariant);
        }
    }
    let writable = (leaf_flags & PTE_WRITABLE) != 0;
    let executable = (leaf_flags & PTE_NX) == 0;
    if writable && executable {
        return Err(PagingError::WritableAndExecutableRejected);
    }
    if alloc.is_reserved(paddr) || !alloc.is_allocated(paddr) {
        return Err(PagingError::FrameNotAllocated);
    }
    if !alloc.is_user_eligible(paddr) {
        return Err(PagingError::FrameNotUserEligible);
    }
    if alloc.is_user_mapped(paddr) {
        return Err(PagingError::FrameAlreadyMapped);
    }
    if lookup_effective(access, user_pml4_phys, vaddr).is_some() {
        return Err(PagingError::AlreadyMapped);
    }

    let mut created = [NewUserTable::EMPTY; 3];
    let mut created_count = 0usize;
    let pdpt = match ensure_user_next_table(
        access, alloc, user_pml4_phys, pml4_index(vaddr), &mut created, &mut created_count,
    ) {
        Ok(v) => v,
        Err(e) => {
            rollback_user_tables(access, alloc, &mut created, &mut created_count);
            return Err(e);
        }
    };
    let pd = match ensure_user_next_table(
        access, alloc, pdpt, pdpt_index(vaddr), &mut created, &mut created_count,
    ) {
        Ok(v) => v,
        Err(e) => {
            rollback_user_tables(access, alloc, &mut created, &mut created_count);
            return Err(e);
        }
    };
    let pt = match ensure_user_next_table(
        access, alloc, pd, pd_index(vaddr), &mut created, &mut created_count,
    ) {
        Ok(v) => v,
        Err(e) => {
            rollback_user_tables(access, alloc, &mut created, &mut created_count);
            return Err(e);
        }
    };
    let leaf_index = pt_index(vaddr);
    if (access.table_entries(pt)[leaf_index] & PTE_PRESENT) != 0 {
        rollback_user_tables(access, alloc, &mut created, &mut created_count);
        return Err(PagingError::AlreadyMapped);
    }

    if alloc.claim_user_mapping(paddr).is_err() {
        rollback_user_tables(access, alloc, &mut created, &mut created_count);
        return Err(PagingError::FrameAlreadyMapped);
    }
    if executable {
        if let Err(e) = downgrade_hhdm_alias(access, alloc, master_pml4_phys, paddr, &mut invalidate) {
            let _ = alloc.release_user_mapping(paddr);
            rollback_user_tables(access, alloc, &mut created, &mut created_count);
            return Err(e);
        }
    }
    access.table_entries_mut(pt)[leaf_index] = paddr | PTE_PRESENT | (leaf_flags & !PTE_HUGE);
    // Flush any stale translation for the newly populated user virtual page.
    invalidate(vaddr);
    Ok(())
}

pub fn validate_user_buffer<A: PhysTableAccess>(
    access: &A,
    user_pml4_phys: u64,
    ptr: u64,
    len: usize,
    write_to_user: bool,
) -> Result<(), UserBufferError> {
    if len == 0 {
        return Ok(());
    }
    if len > MAX_USER_COPY {
        return Err(UserBufferError::TooLarge);
    }
    let last = ptr
        .checked_add((len - 1) as u64)
        .ok_or(UserBufferError::AddressOverflow)?;
    if ptr < USER_MIN_ADDR || last > USER_MAX_ADDR {
        return Err(UserBufferError::OutsideUserRange);
    }

    let mut page = align_down_4k(ptr);
    let last_page = align_down_4k(last);
    loop {
        if !user_page_allowed(page) {
            return Err(UserBufferError::OutsideUserRange);
        }
        let (pt_phys, index, leaf, e4, dirs) =
            user_leaf_entry(access, user_pml4_phys, page)
                .map_err(|e| match e {
                    PagingError::UnsupportedHugePage => UserBufferError::UnsupportedHugePage,
                    _ => UserBufferError::Unmapped,
                })?;
        let _ = (pt_phys, index);
        if (e4 & PTE_USER) == 0 || (dirs & PTE_USER) == 0 || (leaf & PTE_USER) == 0 {
            return Err(UserBufferError::NotUserAccessible);
        }
        if write_to_user
            && ((e4 & PTE_WRITABLE) == 0
                || (dirs & PTE_WRITABLE) == 0
                || (leaf & PTE_WRITABLE) == 0)
        {
            return Err(UserBufferError::ReadOnlyDestination);
        }
        if page == last_page {
            break;
        }
        page = page.checked_add(PAGE_SIZE).ok_or(UserBufferError::AddressOverflow)?;
    }
    Ok(())
}


/// Failure reasons for the mandatory pre-`SYSRETQ` validation gate (M2_SPEC v0.2.2 Section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysretValidationError {
    NonCanonicalRip,
    RipOutOfUserRange,
    RipUnmapped,
    RipNotUserAccessible,
    RipNotExecutable,
    RipWritable,
    NonCanonicalRsp,
    RspOutOfUserRange,
    RspUnmapped,
    RspNotUserAccessible,
    RspNotWritable,
    RspExecutable,
}

#[inline]
pub const fn is_canonical_x86_64(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

/// Mandatory Ring 0 pre-`SYSRETQ` validation gate (M2_SPEC v0.2.2 Section 5.1):
/// 1. `frame.rcx` (user RIP) must be canonical, inside `[USER_MIN_ADDR, USER_MAX_ADDR]`,
///    in an allowed user page, and mapped `PRESENT | USER` with `WRITABLE == 0` and `NX == 0`.
/// 2. `frame.user_rsp` must be canonical, inside `[USER_MIN_ADDR, USER_MAX_ADDR]`, and its active
///    stack probe (`user_rsp.saturating_sub(8)` when `user_rsp > USER_MIN_ADDR`, else `user_rsp`)
///    must lie in an allowed user page mapped `PRESENT | USER | WRITABLE | NX`.
/// 3. Sanitizes `frame.r11` via `sanitize_sysret_rflags` only when both checks pass.
pub fn validate_sysret_context<A: PhysTableAccess>(
    access: &A,
    user_pml4_phys: u64,
    frame: &mut SyscallFrame,
) -> Result<(), SysretValidationError> {
    let rip = frame.rcx;
    if !is_canonical_x86_64(rip) {
        return Err(SysretValidationError::NonCanonicalRip);
    }
    if rip < USER_MIN_ADDR || rip > USER_MAX_ADDR || !user_page_allowed(align_down_4k(rip)) {
        return Err(SysretValidationError::RipOutOfUserRange);
    }
    match lookup_effective(access, user_pml4_phys, rip) {
        None => return Err(SysretValidationError::RipUnmapped),
        Some((_, _, _, false)) => return Err(SysretValidationError::RipNotUserAccessible),
        Some((_, true, _, true)) => return Err(SysretValidationError::RipWritable),
        Some((_, false, false, true)) => return Err(SysretValidationError::RipNotExecutable),
        Some((_, false, true, true)) => {}
    }

    let rsp = frame.user_rsp;
    if !is_canonical_x86_64(rsp) {
        return Err(SysretValidationError::NonCanonicalRsp);
    }
    if rsp < USER_MIN_ADDR || rsp > USER_MAX_ADDR {
        return Err(SysretValidationError::RspOutOfUserRange);
    }
    let stack_probe = if rsp > USER_MIN_ADDR {
        rsp.saturating_sub(8)
    } else {
        rsp
    };
    if stack_probe < USER_MIN_ADDR
        || stack_probe > USER_MAX_ADDR
        || !user_page_allowed(align_down_4k(stack_probe))
    {
        return Err(SysretValidationError::RspOutOfUserRange);
    }
    match lookup_effective(access, user_pml4_phys, stack_probe) {
        None => return Err(SysretValidationError::RspUnmapped),
        Some((_, _, _, false)) => return Err(SysretValidationError::RspNotUserAccessible),
        Some((_, false, _, true)) => return Err(SysretValidationError::RspNotWritable),
        Some((_, true, true, true)) => return Err(SysretValidationError::RspExecutable),
        Some((_, true, false, true)) => {}
    }

    frame.r11 = sanitize_sysret_rflags(frame.r11);
    Ok(())
}

pub fn unmap_user_page<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    user_pml4_phys: u64,
    vaddr: u64,
    mut invalidate: impl FnMut(u64),
) -> Result<u64, PagingError> {
    if !vaddr.is_multiple_of(PAGE_SIZE) || !user_page_allowed(vaddr)
        || (user_pml4_phys & PTE_ADDR_MASK) == (master_pml4_phys & PTE_ADDR_MASK)
    {
        return Err(PagingError::InvalidUserAddress);
    }
    let (pt_phys, index, leaf, e4, dirs) = user_leaf_entry(access, user_pml4_phys, vaddr)?;
    if (e4 & PTE_USER) == 0 || (dirs & PTE_USER) == 0 || (leaf & PTE_USER) == 0 {
        return Err(PagingError::UserMappingInvariant);
    }
    let phys = leaf & PTE_ADDR_MASK;
    if !alloc.is_user_mapped(phys) {
        return Err(PagingError::UserMappingInvariant);
    }
    let executable = (leaf & PTE_NX) == 0;
    access.table_entries_mut(pt_phys)[index] = 0;
    invalidate(vaddr);
    if executable {
        restore_hhdm_alias(access, master_pml4_phys, phys, &mut invalidate)?;
    }
    alloc.release_user_mapping(phys).map_err(|_| PagingError::UserMappingInvariant)?;
    access.zero_frame(phys);
    alloc.deallocate(phys).map_err(|_| PagingError::UserMappingInvariant)?;
    Ok(phys)
}

pub fn destroy_user_address_space<A: PhysTableAccess>(
    access: &mut A,
    alloc: &mut PhysFrameAllocator,
    user_pml4_phys: u64,
    master_pml4_phys: u64,
    active_pml4_phys: u64,
    mut invalidate: impl FnMut(u64),
) -> Result<(), PagingError> {
    let user_root = user_pml4_phys & PTE_ADDR_MASK;
    let master_root = master_pml4_phys & PTE_ADDR_MASK;
    let active_root = active_pml4_phys & PTE_ADDR_MASK;
    if active_root != master_root || user_root == master_root {
        return Err(PagingError::ActiveAddressSpace);
    }
    for index in 256..512 {
        if access.table_entries(user_root)[index] != access.table_entries(master_root)[index]
            || (access.table_entries(user_root)[index] & PTE_USER) != 0
        {
            return Err(PagingError::UserMappingInvariant);
        }
    }

    for i4 in 0..256 {
        let e4 = access.table_entries(user_root)[i4];
        if (e4 & PTE_PRESENT) == 0 {
            continue;
        }
        if (e4 & (PTE_USER | PTE_HUGE)) != PTE_USER {
            return Err(PagingError::UserMappingInvariant);
        }
        let pdpt_phys = e4 & PTE_ADDR_MASK;
        for i3 in 0..512 {
            let e3 = access.table_entries(pdpt_phys)[i3];
            if (e3 & PTE_PRESENT) == 0 {
                continue;
            }
            if (e3 & (PTE_USER | PTE_HUGE)) != PTE_USER {
                return Err(PagingError::UnsupportedHugePage);
            }
            let pd_phys = e3 & PTE_ADDR_MASK;
            for i2 in 0..512 {
                let e2 = access.table_entries(pd_phys)[i2];
                if (e2 & PTE_PRESENT) == 0 {
                    continue;
                }
                if (e2 & (PTE_USER | PTE_HUGE)) != PTE_USER {
                    return Err(PagingError::UnsupportedHugePage);
                }
                let pt_phys = e2 & PTE_ADDR_MASK;
                for i1 in 0..512 {
                    let leaf = access.table_entries(pt_phys)[i1];
                    if (leaf & PTE_PRESENT) == 0 {
                        continue;
                    }
                    if (leaf & PTE_USER) == 0 || (leaf & PTE_GLOBAL) != 0 {
                        return Err(PagingError::UserMappingInvariant);
                    }
                    let vaddr = canonical_vaddr(i4, i3, i2, i1);
                    if !user_page_allowed(vaddr) {
                        return Err(PagingError::InvalidUserAddress);
                    }
                    let phys = leaf & PTE_ADDR_MASK;
                    if !alloc.is_user_mapped(phys) {
                        return Err(PagingError::UserMappingInvariant);
                    }
                    let executable = (leaf & PTE_NX) == 0;
                    access.table_entries_mut(pt_phys)[i1] = 0;
                    invalidate(vaddr);
                    if executable {
                        restore_hhdm_alias(access, master_root, phys, &mut invalidate)?;
                    }
                    alloc.release_user_mapping(phys).map_err(|_| PagingError::UserMappingInvariant)?;
                    access.zero_frame(phys);
                    alloc.deallocate(phys).map_err(|_| PagingError::UserMappingInvariant)?;
                }
                access.table_entries_mut(pd_phys)[i2] = 0;
                access.zero_frame(pt_phys);
                alloc.deallocate(pt_phys).map_err(|_| PagingError::UserMappingInvariant)?;
            }
            access.table_entries_mut(pdpt_phys)[i3] = 0;
            access.zero_frame(pd_phys);
            alloc.deallocate(pd_phys).map_err(|_| PagingError::UserMappingInvariant)?;
        }
        access.table_entries_mut(user_root)[i4] = 0;
        access.zero_frame(pdpt_phys);
        alloc.deallocate(pdpt_phys).map_err(|_| PagingError::UserMappingInvariant)?;
    }

    access.zero_frame(user_root);
    alloc.deallocate(user_root).map_err(|_| PagingError::UserMappingInvariant)?;
    Ok(())
}

pub fn audit_user_pml4<A: PhysTableAccess>(
    access: &A,
    user_pml4_phys: u64,
    master_pml4_phys: u64,
    sections: &KernelSectionLayout,
    scratch: &mut AliasAuditScratch,
) -> Result<AliasAuditSummary, UserAddressSpaceAuditError> {
    scratch.reset();
    let user_root = access.table_entries(user_pml4_phys);
    let master_root = access.table_entries(master_pml4_phys);
    for (index, (&user_entry, &master_entry)) in
        user_root.iter().zip(master_root.iter()).enumerate().skip(256)
    {
        if user_entry != master_entry {
            return Err(UserAddressSpaceAuditError::UpperHalfMismatch { pml4_index: index });
        }
    }

    let mut audited_4k = 0usize;
    let mut audited_2m = 0usize;
    for (i4, &e4) in user_root.iter().enumerate() {
        if (e4 & PTE_PRESENT) == 0 {
            continue;
        }
        let user_half = i4 < 256;
        if user_half && (e4 & PTE_USER) == 0 {
            return Err(UserAddressSpaceAuditError::SupervisorMapping {
                virt: canonical_vaddr(i4, 0, 0, 0),
            });
        }
        if !user_half && (e4 & PTE_USER) != 0 {
            return Err(UserAddressSpaceAuditError::UpperHalfUserAccessible {
                virt: canonical_vaddr(i4, 0, 0, 0),
            });
        }
        let pdpt = access.table_entries(e4 & PTE_ADDR_MASK);
        for (i3, &e3) in pdpt.iter().enumerate() {
            if (e3 & PTE_PRESENT) == 0 {
                continue;
            }
            let v3 = canonical_vaddr(i4, i3, 0, 0);
            if user_half && (e3 & PTE_USER) == 0 {
                return Err(UserAddressSpaceAuditError::SupervisorMapping { virt: v3 });
            }
            if !user_half && (e3 & PTE_USER) != 0 {
                return Err(UserAddressSpaceAuditError::UpperHalfUserAccessible { virt: v3 });
            }
            if (e3 & PTE_HUGE) != 0 {
                if user_half {
                    return Err(UserAddressSpaceAuditError::UnsupportedUserHugePage { virt: v3 });
                }
                let writable = (e4 & e3 & PTE_WRITABLE) != 0;
                let executable = ((e4 | e3) & PTE_NX) == 0;
                let base = e3 & PTE_1G_ADDR_MASK;
                let mut off = 0u64;
                while off < (1u64 << 30) && base + off < MAX_MANAGED_PHYS {
                    scratch.mark_2m(base + off, writable, executable);
                    audited_2m += 1;
                    off += HUGE_PAGE_SIZE;
                }
                continue;
            }
            let pd = access.table_entries(e3 & PTE_ADDR_MASK);
            for (i2, &e2) in pd.iter().enumerate() {
                if (e2 & PTE_PRESENT) == 0 {
                    continue;
                }
                let v2 = canonical_vaddr(i4, i3, i2, 0);
                if user_half && (e2 & PTE_USER) == 0 {
                    return Err(UserAddressSpaceAuditError::SupervisorMapping { virt: v2 });
                }
                if !user_half && (e2 & PTE_USER) != 0 {
                    return Err(UserAddressSpaceAuditError::UpperHalfUserAccessible { virt: v2 });
                }
                if (e2 & PTE_HUGE) != 0 {
                    if user_half {
                        return Err(UserAddressSpaceAuditError::UnsupportedUserHugePage { virt: v2 });
                    }
                    let writable = (e4 & e3 & e2 & PTE_WRITABLE) != 0;
                    let executable = ((e4 | e3 | e2) & PTE_NX) == 0;
                    scratch.mark_2m(e2 & PTE_2M_ADDR_MASK, writable, executable);
                    audited_2m += 1;
                    continue;
                }
                let pt = access.table_entries(e2 & PTE_ADDR_MASK);
                for (i1, &leaf) in pt.iter().enumerate() {
                    if (leaf & PTE_PRESENT) == 0 {
                        continue;
                    }
                    let virt = canonical_vaddr(i4, i3, i2, i1);
                    let writable = (e4 & e3 & e2 & leaf & PTE_WRITABLE) != 0;
                    let executable = ((e4 | e3 | e2 | leaf) & PTE_NX) == 0;
                    let user = (e4 & e3 & e2 & leaf & PTE_USER) != 0;
                    if user_half {
                        if !user {
                            return Err(UserAddressSpaceAuditError::SupervisorMapping { virt });
                        }
                        if !user_page_allowed(virt) || virt > USER_MAX_ADDR {
                            return Err(UserAddressSpaceAuditError::UserAddressOutsideRange { virt });
                        }
                        if writable && executable {
                            return Err(UserAddressSpaceAuditError::WritableAndExecutableMapping { virt });
                        }
                    } else if user || (leaf & PTE_USER) != 0 {
                        return Err(UserAddressSpaceAuditError::UpperHalfUserAccessible { virt });
                    }
                    scratch.mark_frame(leaf & PTE_ADDR_MASK, writable, executable);
                    audited_4k += 1;
                }
            }
        }
    }

    let mut exec_frames = 0usize;
    let mut write_frames = 0usize;
    for word in 0..scratch.seen_writable.len() {
        let writable = scratch.seen_writable[word];
        let executable = scratch.seen_executable[word];
        let both = writable & executable;
        if both != 0 {
            let bit = both.trailing_zeros() as usize;
            let phys = ((word * 64 + bit) as u64) * PAGE_SIZE;
            return Err(UserAddressSpaceAuditError::WritableAndExecutableAlias { phys });
        }
        exec_frames += executable.count_ones() as usize;
        write_frames += writable.count_ones() as usize;
    }

    let mut text = align_down_4k(sections.text_phys.start);
    let text_end = align_up_4k(sections.text_phys.end).unwrap_or(sections.text_phys.end);
    while text < text_end {
        let idx = (text / PAGE_SIZE) as usize;
        if (scratch.seen_executable[idx / 64] & (1u64 << (idx % 64))) == 0 {
            return Err(UserAddressSpaceAuditError::KernelTextNotExecutable { phys: text });
        }
        text += PAGE_SIZE;
    }
    let mut rodata = align_down_4k(sections.rodata_phys.start);
    let rodata_end = align_up_4k(sections.rodata_phys.end).unwrap_or(sections.rodata_phys.end);
    while rodata < rodata_end {
        let idx = (rodata / PAGE_SIZE) as usize;
        let mask = 1u64 << (idx % 64);
        if (scratch.seen_writable[idx / 64] & mask) != 0
            || (scratch.seen_executable[idx / 64] & mask) != 0
        {
            return Err(UserAddressSpaceAuditError::RodataWritableOrExecutable { phys: rodata });
        }
        rodata += PAGE_SIZE;
    }
    Ok(AliasAuditSummary {
        audited_4k_pages: audited_4k,
        audited_2m_pages: audited_2m,
        executable_frames: exec_frames,
        writable_frames: write_frames,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::ReservationPlanner;
    use aegis_abi::layout::{USER_NULL_GUARD_END, USER_STACK_BOTTOM, USER_STACK_TOP};

    struct MockPhysMem {
        frames: Vec<[u64; 512]>,
    }

    impl MockPhysMem {
        fn new(num_frames: usize) -> Self {
            Self {
                frames: vec![[0u64; 512]; num_frames],
            }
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

    #[test]
    fn master_pml4_enforces_hhdm_ro_aliases_and_catches_wx_violation() {
        // 8 MiB simulated physical RAM (2048 frames)
        let mut mem = MockPhysMem::new(2048);
        let sections = KernelSectionLayout {
            boot_phys: PhysRange::new(0x0010_0000, 0x0010_2000),
            text_phys: PhysRange::new(0x0010_2000, 0x0010_6000),
            rodata_phys: PhysRange::new(0x0010_6000, 0x0010_8000),
            data_bss_phys: PhysRange::new(0x0010_8000, 0x0010_C000),
            full_kernel_phys: PhysRange::new(0x0010_0000, 0x0010_C000),
        };

        let mut planner = ReservationPlanner::new();
        planner.add_available(0x0000_0000, 0x0080_0000).unwrap();
        planner.reserve(0x0000_0000, 0x0010_0000).unwrap();
        planner
            .reserve(sections.full_kernel_phys.start, sections.full_kernel_phys.end)
            .unwrap();

        let mut alloc = PhysFrameAllocator::new_all_reserved();
        alloc.init_from_planner(&planner);

        let (pml4, stack) =
            build_master_kernel_pml4(&mut mem, &mut alloc, &sections, 0x0080_0000, false).unwrap();

        // Verify HHDM alias for .text is strictly RO+NX and kernel mapping is R+X
        let (_, w_hhdm_text, x_hhdm_text, u_hhdm_text) =
            lookup_effective(&mem, pml4, PHYS_MAP_BASE + 0x0010_2000).unwrap();
        assert!(!w_hhdm_text && !x_hhdm_text && !u_hhdm_text);

        let (_, w_kern_text, x_kern_text, u_kern_text) =
            lookup_effective(&mem, pml4, KERNEL_VIRT_OFFSET + 0x0010_2000).unwrap();
        assert!(!w_kern_text && x_kern_text && !u_kern_text);

        // Verify HHDM alias for .rodata is strictly RO+NX
        let (_, w_hhdm_ro, x_hhdm_ro, _) =
            lookup_effective(&mem, pml4, PHYS_MAP_BASE + 0x0010_6000).unwrap();
        assert!(!w_hhdm_ro && !x_hhdm_ro);

        // Global alias audit MUST pass on clean master PML4
        let mut scratch = AliasAuditScratch::new();
        let summary = audit_master_pml4(&mem, pml4, &sections, &stack, &mut scratch).unwrap();
        assert_eq!(summary.executable_frames, 4); // 4 pages of .text
        assert!(summary.audited_4k_pages >= 512);

        // Negative test: sabotage the HHDM PTE for .text to make it writable -> audit MUST catch it!
        let hhdm_text_vaddr = PHYS_MAP_BASE + 0x0010_2000;
        let e4 = mem.table_entries(pml4)[pml4_index(hhdm_text_vaddr)];
        let e3 = mem.table_entries(e4 & PTE_ADDR_MASK)[pdpt_index(hhdm_text_vaddr)];
        let e2 = mem.table_entries(e3 & PTE_ADDR_MASK)[pd_index(hhdm_text_vaddr)];
        mem.table_entries_mut(e2 & PTE_ADDR_MASK)[pt_index(hhdm_text_vaddr)] |= PTE_WRITABLE;

        assert_eq!(
            audit_master_pml4(&mem, pml4, &sections, &stack, &mut scratch),
            Err(AliasAuditError::WritableAndExecutableAlias { phys: 0x0010_2000 })
        );
    }

    #[test]
    fn allocates_ist_and_rsp0_stacks_preserving_slot0_and_all_7_guards() {
        let mut mem = MockPhysMem::new(2048);
        let sections = KernelSectionLayout {
            boot_phys: PhysRange::new(0x0010_0000, 0x0010_2000),
            text_phys: PhysRange::new(0x0010_2000, 0x0010_6000),
            rodata_phys: PhysRange::new(0x0010_6000, 0x0010_8000),
            data_bss_phys: PhysRange::new(0x0010_8000, 0x0010_C000),
            full_kernel_phys: PhysRange::new(0x0010_0000, 0x0010_C000),
        };
        let mut planner = ReservationPlanner::new();
        planner.add_available(0x0000_0000, 0x0080_0000).unwrap();
        planner.reserve(0x0000_0000, 0x0010_0000).unwrap();
        planner
            .reserve(sections.full_kernel_phys.start, sections.full_kernel_phys.end)
            .unwrap();
        let mut alloc = PhysFrameAllocator::new_all_reserved();
        alloc.init_from_planner(&planner);

        let (pml4, slot0) =
            build_master_kernel_pml4(&mut mem, &mut alloc, &sections, 0x0080_0000, false).unwrap();

        // Slot 0 must never be re-allocated
        assert_eq!(
            allocate_kernel_stack_slot(&mut mem, &mut alloc, pml4, 0),
            Err(PagingError::AlreadyMapped)
        );

        let mut stacks = [slot0; 7];
        for slot in 1..=6u64 {
            stacks[slot as usize] =
                allocate_kernel_stack_slot(&mut mem, &mut alloc, pml4, slot).unwrap();
        }
        for s in &stacks {
            assert_eq!(audit_kernel_stack(&mem, pml4, s), Ok(()));
        }
        let mut scratch = AliasAuditScratch::new();
        assert!(audit_master_pml4(&mem, pml4, &sections, &slot0, &mut scratch).is_ok());
    }

    fn user_test_fixture() -> (MockPhysMem, PhysFrameAllocator, u64, KernelSectionLayout, StackAllocation) {
        let mut mem = MockPhysMem::new(2048); // 8 MiB mock RAM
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
        // Keep every frame below 2 MiB unavailable so test-owned frames are first allocated
        // inside a genuine 2 MiB HHDM huge-page leaf.
        planner.reserve(0x0010_C000, 0x0020_0000).unwrap();
        let mut alloc = PhysFrameAllocator::new_all_reserved();
        alloc.init_from_planner(&planner);
        let (master, stack) =
            build_master_kernel_pml4(&mut mem, &mut alloc, &sections, 0x0080_0000, false).unwrap();
        (mem, alloc, master, sections, stack)
    }

    #[test]
    fn m2c_create_map_splits_hhdm_and_audits_global_wx() {
        let (mut mem, mut alloc, master, sections, _) = user_test_fixture();
        let master_high = *mem.table_entries(master);
        let user_root = create_user_pml4(&mut mem, &mut alloc, master).unwrap();
        assert!(mem.table_entries(user_root)[..256].iter().all(|&entry| entry == 0));
        for (index, (&user_entry, &master_entry)) in mem
            .table_entries(user_root)
            .iter()
            .zip(master_high.iter())
            .enumerate()
            .skip(256)
        {
            assert_eq!(user_entry, master_entry, "upper-half entry {index} differs");
        }

        let code = alloc.allocate_user_frame().unwrap();
        assert!(code.addr >= 0x0020_0000 && code.addr < 0x0040_0000);
        let mut invalidated = Vec::new();
        map_user_page(
            &mut mem, &mut alloc, master, user_root,
            USER_MIN_ADDR, code.addr, PTE_USER,
            |va| invalidated.push(va),
        ).unwrap();

        let (user_phys, user_w, user_x, user_u) =
            lookup_effective(&mem, user_root, USER_MIN_ADDR).unwrap();
        assert_eq!(user_phys, code.addr);
        assert!(!user_w && user_x && user_u);

        let (alias_phys, alias_w, alias_x, alias_u) =
            lookup_effective(&mem, master, PHYS_MAP_BASE + code.addr).unwrap();
        assert_eq!(alias_phys, code.addr);
        assert!(!alias_w && !alias_x && !alias_u);

        let (neighbor_phys, neighbor_w, neighbor_x, neighbor_u) =
            lookup_effective(&mem, master, PHYS_MAP_BASE + code.addr + PAGE_SIZE).unwrap();
        assert_eq!(neighbor_phys, code.addr + PAGE_SIZE);
        assert!(neighbor_w && !neighbor_x && !neighbor_u);
        assert!(invalidated.contains(&(PHYS_MAP_BASE + (code.addr & !(HUGE_PAGE_SIZE - 1)))));
        assert!(invalidated.contains(&(PHYS_MAP_BASE + code.addr)));

        let mut scratch = AliasAuditScratch::new();
        audit_user_pml4(&mem, user_root, master, &sections, &mut scratch).unwrap();

        // Corrupt only the shared HHDM alias; the cross-half audit must catch W+X.
        let hhdm = PHYS_MAP_BASE + code.addr;
        let e4 = mem.table_entries(master)[pml4_index(hhdm)];
        let e3 = mem.table_entries(e4 & PTE_ADDR_MASK)[pdpt_index(hhdm)];
        let e2 = mem.table_entries(e3 & PTE_ADDR_MASK)[pd_index(hhdm)];
        let pt = e2 & PTE_ADDR_MASK;
        mem.table_entries_mut(pt)[pt_index(hhdm)] |= PTE_WRITABLE;
        assert_eq!(
            audit_user_pml4(&mem, user_root, master, &sections, &mut scratch),
            Err(UserAddressSpaceAuditError::WritableAndExecutableAlias { phys: code.addr })
        );
    }

    #[test]
    fn m2c_user_buffer_validation_checks_every_page_and_permission() {
        let (mut mem, mut alloc, master, _, _) = user_test_fixture();
        let user_root = create_user_pml4(&mut mem, &mut alloc, master).unwrap();
        let rw = alloc.allocate_user_frame().unwrap();
        let ro = alloc.allocate_user_frame().unwrap();
        map_user_page(
            &mut mem, &mut alloc, master, user_root,
            USER_MIN_ADDR + PAGE_SIZE, rw.addr,
            PTE_USER | PTE_WRITABLE | PTE_NX, |_| {},
        ).unwrap();
        map_user_page(
            &mut mem, &mut alloc, master, user_root,
            USER_MIN_ADDR + 3 * PAGE_SIZE, ro.addr,
            PTE_USER | PTE_NX, |_| {},
        ).unwrap();

        assert_eq!(validate_user_buffer(&mem, user_root, USER_MIN_ADDR + PAGE_SIZE + 8, 64, false), Ok(()));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_MIN_ADDR + PAGE_SIZE + 8, 64, true), Ok(()));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_MIN_ADDR + 3 * PAGE_SIZE, 8, false), Ok(()));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_MIN_ADDR + 3 * PAGE_SIZE, 8, true), Err(UserBufferError::ReadOnlyDestination));
        assert_eq!(validate_user_buffer(&mem, user_root, PHYS_MAP_BASE, 8, false), Err(UserBufferError::OutsideUserRange));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_MIN_ADDR, 8, false), Err(UserBufferError::Unmapped));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_MIN_ADDR + PAGE_SIZE * 2 - 4, 8, false), Err(UserBufferError::Unmapped));
        assert_eq!(validate_user_buffer(&mem, user_root, u64::MAX - 3, 8, false), Err(UserBufferError::AddressOverflow));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_MIN_ADDR, MAX_USER_COPY + 1, false), Err(UserBufferError::TooLarge));
        assert_eq!(validate_user_buffer(&mem, user_root, u64::MAX, 0, false), Ok(()));
        assert_eq!(validate_user_buffer(&mem, user_root, 0x003F_FFFF, 2, false), Err(UserBufferError::OutsideUserRange));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_STACK_BOTTOM - PAGE_SIZE, PAGE_SIZE as usize, false), Err(UserBufferError::OutsideUserRange));
        assert_eq!(validate_user_buffer(&mem, user_root, USER_MAX_ADDR, 2, false), Err(UserBufferError::OutsideUserRange));
    }

    #[test]
    fn m2c_exclusive_user_frame_ownership_prevents_double_mapping() {
        let (mut mem, mut alloc, master, _, _) = user_test_fixture();
        let user_a = create_user_pml4(&mut mem, &mut alloc, master).unwrap();
        let user_b = create_user_pml4(&mut mem, &mut alloc, master).unwrap();
        let kernel_only_frame = alloc.allocate().unwrap();
        assert_eq!(
            map_user_page(
                &mut mem, &mut alloc, master, user_a, USER_MIN_ADDR,
                kernel_only_frame.addr, PTE_USER | PTE_WRITABLE | PTE_NX, |_| {},
            ),
            Err(PagingError::FrameNotUserEligible)
        );
        alloc.deallocate(kernel_only_frame.addr).unwrap();

        let frame = alloc.allocate_user_frame().unwrap();
        map_user_page(
            &mut mem, &mut alloc, master, user_a, USER_MIN_ADDR,
            frame.addr, PTE_USER | PTE_WRITABLE | PTE_NX, |_| {},
        ).unwrap();
        assert_eq!(
            map_user_page(
                &mut mem, &mut alloc, master, user_b, USER_MIN_ADDR,
                frame.addr, PTE_USER | PTE_NX, |_| {},
            ),
            Err(PagingError::FrameAlreadyMapped)
        );
        assert_eq!(
            map_user_page(
                &mut mem, &mut alloc, master, user_a, USER_NULL_GUARD_END - PAGE_SIZE,
                frame.addr + PAGE_SIZE, PTE_USER | PTE_WRITABLE | PTE_NX, |_| {},
            ),
            Err(PagingError::InvalidUserAddress)
        );
        assert_eq!(
            map_user_page(
                &mut mem, &mut alloc, master, user_a, USER_MIN_ADDR + PAGE_SIZE,
                frame.addr + PAGE_SIZE, PTE_USER | PTE_WRITABLE, |_| {},
            ),
            Err(PagingError::WritableAndExecutableRejected)
        );
    }

    #[test]
    fn m2c_unmap_restores_alias_scrubs_and_reuses_exact_frame() {
        let (mut mem, mut alloc, master, _, _) = user_test_fixture();
        let user_root = create_user_pml4(&mut mem, &mut alloc, master).unwrap();
        let code = alloc.allocate_user_frame().unwrap();
        map_user_page(
            &mut mem, &mut alloc, master, user_root,
            USER_MIN_ADDR, code.addr, PTE_USER, |_| {},
        ).unwrap();
        mem.frames[(code.addr / PAGE_SIZE) as usize].fill(0xA5A5_A5A5_A5A5_A5A5);
        let mut invalidated = Vec::new();
        assert_eq!(
            unmap_user_page(&mut mem, &mut alloc, master, user_root, USER_MIN_ADDR, |va| invalidated.push(va)),
            Ok(code.addr)
        );
        assert!(invalidated.contains(&USER_MIN_ADDR));
        assert!(invalidated.contains(&(PHYS_MAP_BASE + code.addr)));
        let (_, writable, executable, user) =
            lookup_effective(&mem, master, PHYS_MAP_BASE + code.addr).unwrap();
        assert!(writable && !executable && !user);
        assert!(mem.frames[(code.addr / PAGE_SIZE) as usize].iter().all(|&word| word == 0));
        assert!(!alloc.is_user_mapped(code.addr));
        let reused = alloc.allocate().unwrap();
        assert_eq!(reused.addr, code.addr);
    }

    #[test]
    fn m2c_teardown_requires_master_active_frees_every_private_frame_and_scrubs() {
        let (mut mem, mut alloc, master, sections, _) = user_test_fixture();

        // Permanently split one general-RAM HHDM 2 MiB leaf, then restore the alias and
        // return the warm-up frame. This models the shared page-table cost before snapshot.
        let warm = alloc.allocate().unwrap();
        downgrade_hhdm_alias(&mut mem, &mut alloc, master, warm.addr, &mut |_| {}).unwrap();
        restore_hhdm_alias(&mut mem, master, warm.addr, &mut |_| {}).unwrap();
        alloc.deallocate(warm.addr).unwrap();
        let baseline_free = alloc.free_frames();

        let code = alloc.allocate_user_frame().unwrap();
        assert_eq!(code.addr, warm.addr);
        mem.frames[(code.addr / PAGE_SIZE) as usize].fill(0xA5A5_A5A5_A5A5_A5A5);
        let user_root = create_user_pml4(&mut mem, &mut alloc, master).unwrap();
        let rw = alloc.allocate_user_frame().unwrap();
        map_user_page(&mut mem, &mut alloc, master, user_root, USER_MIN_ADDR, code.addr, PTE_USER, |_| {}).unwrap();
        map_user_page(
            &mut mem, &mut alloc, master, user_root, USER_MIN_ADDR + PAGE_SIZE,
            rw.addr, PTE_USER | PTE_WRITABLE | PTE_NX, |_| {},
        ).unwrap();
        let mut scratch = AliasAuditScratch::new();
        audit_user_pml4(&mem, user_root, master, &sections, &mut scratch).unwrap();

        assert_eq!(
            destroy_user_address_space(&mut mem, &mut alloc, user_root, master, user_root, |_| {}),
            Err(PagingError::ActiveAddressSpace)
        );
        let shared_high = *mem.table_entries(master);
        let mut invalidated = Vec::new();
        destroy_user_address_space(
            &mut mem, &mut alloc, user_root, master, master,
            |va| invalidated.push(va),
        ).unwrap();
        assert_eq!(alloc.free_frames(), baseline_free);
        assert_eq!(*mem.table_entries(master), shared_high);
        assert!(invalidated.contains(&USER_MIN_ADDR));
        assert!(invalidated.contains(&(USER_MIN_ADDR + PAGE_SIZE)));
        assert!(invalidated.contains(&(PHYS_MAP_BASE + code.addr)));
        assert!(mem.frames[(code.addr / PAGE_SIZE) as usize].iter().all(|&word| word == 0));
        assert!(!alloc.is_user_mapped(code.addr));

        // Lowest-frame allocator must hand the exact former user frame back first.
        let p_b = alloc.allocate().unwrap();
        assert_eq!(p_b.addr, code.addr);
        assert!(mem.frames[(p_b.addr / PAGE_SIZE) as usize].iter().all(|&word| word == 0));
    }


    #[test]
    fn m2e01_validate_sysret_context_enforces_rip_rsp_wx_and_rflags() {
        let mut mem = MockPhysMem::new(2048);
        let sections = KernelSectionLayout {
            boot_phys: PhysRange::new(0x0010_0000, 0x0010_2000),
            text_phys: PhysRange::new(0x0010_2000, 0x0010_6000),
            rodata_phys: PhysRange::new(0x0010_6000, 0x0010_8000),
            data_bss_phys: PhysRange::new(0x0010_8000, 0x0010_C000),
            full_kernel_phys: PhysRange::new(0x0010_0000, 0x0010_C000),
        };
        let mut planner = ReservationPlanner::new();
        planner.add_available(0x0000_0000, 0x0080_0000).unwrap();
        planner.reserve(0x0000_0000, 0x0010_0000).unwrap();
        planner
            .reserve(sections.full_kernel_phys.start, sections.full_kernel_phys.end)
            .unwrap();
        let mut alloc = PhysFrameAllocator::new_all_reserved();
        alloc.init_from_planner(&planner);

        let (master, _stack) =
            build_master_kernel_pml4(&mut mem, &mut alloc, &sections, 0x0080_0000, true).unwrap();
        let user_root = create_user_pml4(&mut mem, &mut alloc, master).unwrap();

        let code_va = USER_MIN_ADDR;
        let ro_va = USER_MIN_ADDR + PAGE_SIZE;
        let rw_va = USER_MIN_ADDR + 2 * PAGE_SIZE;
        let stack_top_page_va = USER_STACK_TOP - PAGE_SIZE;

        let f_code = alloc.allocate_user_frame().unwrap();
        let f_ro = alloc.allocate_user_frame().unwrap();
        let f_rw = alloc.allocate_user_frame().unwrap();
        let f_stk = alloc.allocate_user_frame().unwrap();

        map_user_page(&mut mem, &mut alloc, master, user_root, code_va, f_code.addr, PTE_USER, |_| {}).unwrap();
        map_user_page(&mut mem, &mut alloc, master, user_root, ro_va, f_ro.addr, PTE_USER | PTE_NX, |_| {}).unwrap();
        map_user_page(
            &mut mem, &mut alloc, master, user_root, rw_va, f_rw.addr,
            PTE_USER | PTE_WRITABLE | PTE_NX, |_| {},
        ).unwrap();
        map_user_page(
            &mut mem, &mut alloc, master, user_root, stack_top_page_va, f_stk.addr,
            PTE_USER | PTE_WRITABLE | PTE_NX, |_| {},
        ).unwrap();

        // 1. Valid RX RIP + RW+NX stack top (USER_STACK_TOP -> probes USER_STACK_TOP - 8) passes and sanitizes R11.
        let mut frame = SyscallFrame::zeroed();
        frame.rcx = code_va + 0x10;
        frame.user_rsp = USER_STACK_TOP;
        frame.r11 = 0xFFFF_FFFF_FFFF_FFFF; // hostile TF/IOPL/NT/AC/RF/VM
        assert_eq!(validate_sysret_context(&mem, user_root, &mut frame), Ok(()));
        assert_eq!(frame.r11, 0x0ED7);

        // 2. Valid mid-stack RSP also passes.
        let mut mid = SyscallFrame::zeroed();
        mid.rcx = code_va;
        mid.user_rsp = USER_STACK_TOP - 64;
        mid.r11 = 0;
        assert_eq!(validate_sysret_context(&mem, user_root, &mut mid), Ok(()));
        assert_eq!(mid.r11, 0x0202);

        // 3. Reject non-canonical RIP (classic Intel SYSRET #GP attack vector).
        let mut bad = frame;
        bad.rcx = 0x0000_8000_0000_0000;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::NonCanonicalRip)
        );

        // 4. Reject kernel-space canonical RIP and null-guard RIP.
        let mut bad = frame;
        bad.rcx = KERNEL_VIRT_OFFSET + 0x10_2000;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RipOutOfUserRange)
        );
        let mut bad = frame;
        bad.rcx = 0x1000;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RipOutOfUserRange)
        );

        // 5. Reject unmapped, RO+NX, and RW+NX RIP.
        let mut bad = frame;
        bad.rcx = USER_MIN_ADDR + 3 * PAGE_SIZE;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RipUnmapped)
        );
        let mut bad = frame;
        bad.rcx = ro_va;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RipNotExecutable)
        );
        let mut bad = frame;
        bad.rcx = rw_va;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RipWritable)
        );

        // 6. Reject non-canonical RSP, kernel RSP, guard-boundary RSP, unmapped RSP, RO RSP, and RX RSP.
        let mut bad = frame;
        bad.user_rsp = 0x0000_8000_0000_0000;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::NonCanonicalRsp)
        );
        let mut bad = frame;
        bad.user_rsp = KERNEL_STACK_BASE + PAGE_SIZE;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RspOutOfUserRange)
        );
        let mut bad = frame;
        bad.user_rsp = USER_STACK_BOTTOM; // probes USER_STACK_GUARD_BASE + 0xFF8 -> rejected
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RspOutOfUserRange)
        );
        let mut bad = frame;
        bad.user_rsp = stack_top_page_va; // probes page below mapped top page -> unmapped
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RspUnmapped)
        );
        let mut bad = frame;
        bad.user_rsp = ro_va + 64;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RspNotWritable)
        );
        let mut bad = frame;
        bad.user_rsp = code_va + 64;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RspNotWritable)
        );

        // 7. Reject sabotaged RWX page as either RIP or RSP.
        let e4 = mem.table_entries(user_root)[pml4_index(rw_va)];
        let e3 = mem.table_entries(e4 & PTE_ADDR_MASK)[pdpt_index(rw_va)];
        let e2 = mem.table_entries(e3 & PTE_ADDR_MASK)[pd_index(rw_va)];
        mem.table_entries_mut(e2 & PTE_ADDR_MASK)[pt_index(rw_va)] &= !PTE_NX;

        let mut bad = frame;
        bad.rcx = rw_va;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RipWritable)
        );
        let mut bad = frame;
        bad.user_rsp = rw_va + 64;
        assert_eq!(
            validate_sysret_context(&mem, user_root, &mut bad),
            Err(SysretValidationError::RspExecutable)
        );
    }
}
