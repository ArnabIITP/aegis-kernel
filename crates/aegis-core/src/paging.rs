//! x86_64 4-Level Page Table Builder, HHDM Alias Enforcement & Global Cross-Alias W^X Audit (M2-A).
//!
//! Enforces M2_SPEC v0.2.2 Section 3.1:
//! - Kernel `.text`: `R+X` in kernel image, **`R+NX`** in HHDM.
//! - Kernel `.rodata`: `R+NX` in kernel image, **`R+NX`** in HHDM.
//! - Kernel `.data`/`.bss`: `R+W+NX` in both kernel image and HHDM.
//! - Kernel `.boot`: unmapped in low half (`PML4[0..255] == 0`), **`R+NX`** in HHDM.
//! - Global alias audit walks EVERY present leaf mapping (4 KiB and 2 MiB) across all 512 PML4
//!   entries and proves NO physical frame has both a writable alias and an executable alias.

use crate::memory::{PhysFrameAllocator, PhysRange, MAX_MANAGED_FRAMES, MAX_MANAGED_PHYS};
use aegis_abi::layout::{
    align_down_4k, align_up_4k, HUGE_PAGE_SIZE, KERNEL_STACK_BASE, KERNEL_STACK_SIZE,
    KERNEL_STACK_STRIDE, KERNEL_VIRT_OFFSET, PAGE_SIZE, PHYS_MAP_BASE, PHYS_MAP_MAX_PHYS,
    StackAllocation,
};

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_NX: u64 = 1 << 63;
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    OutOfMemory,
    UnalignedAddress,
    AlreadyMapped,
    WritableAndExecutableRejected,
    HugePageConflict,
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
        let phys = (e3 & PTE_ADDR_MASK) + (vaddr & 0x3FFF_FFFF);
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
        let phys = (e2 & PTE_ADDR_MASK) + (vaddr & 0x1F_FFFF);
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
                    scratch.mark_2m(e2 & PTE_ADDR_MASK, w, x);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::ReservationPlanner;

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
}
