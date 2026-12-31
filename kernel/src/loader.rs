//! Bare-metal wrapper for the M2-D transactional ELF loader.
//!
//! This module keeps the master CR3 active, resolves the named Multiboot2 module before
//! constructing an HHDM slice, and serializes all allocator/page-table mutations.

use aegis_abi::layout::PHYS_MAP_MAX_PHYS;
use aegis_core::loader::{
    destroy_loaded_user_image, load_elf64_transactional, ElfLoadError,
    LoadedUserImage,
};
use aegis_core::memory::PhysFrameAllocator;
use aegis_core::multiboot2::{BootModule, ModuleLookupError};
use aegis_core::paging::{AliasAuditScratch, KernelSectionLayout, PagingError, PTE_ADDR_MASK};

use crate::mm::{self, HhdmTableAccess};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelLoaderError {
    ModuleLookup(ModuleLookupError),
    InvalidModuleRange,
    ModuleOutsideHhdm,
    Image(ElfLoadError),
    Destroy(PagingError),
}

#[derive(Debug)]
pub struct LoadedModuleImage {
    pub module: BootModule,
    pub image: LoadedUserImage,
}

/// Resolve the user ELF by its complete Multiboot2 module command line and load it.
/// find_unique_module() enforces exact name matching, uniqueness, a non-empty range,
/// and non-overlap with other modules before any physical slice is formed.
pub fn load_named_user_module(
    modules: &[BootModule],
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    sections: &KernelSectionLayout,
    audit_scratch: &mut AliasAuditScratch,
) -> Result<LoadedModuleImage, KernelLoaderError> {
    let module = find_named_user_module(modules)?;
    let image = load_user_module(
        module,
        alloc,
        master_pml4_phys,
        sections,
        audit_scratch,
    )?;
    Ok(LoadedModuleImage { module, image })
}

/// Find one M2-D user module from the already parsed Multiboot2 module list.
pub fn find_named_user_module(modules: &[BootModule]) -> Result<BootModule, KernelLoaderError> {
    if modules.is_empty() {
        return Err(KernelLoaderError::ModuleLookup(ModuleLookupError::Empty));
    }
    let mut found = None;
    for (index, module) in modules.iter().enumerate() {
        if module.cmdline_bytes() == b"aegis-user-m2d" {
            if found.is_some() {
                return Err(KernelLoaderError::ModuleLookup(ModuleLookupError::Ambiguous));
            }
            found = Some(index);
        }
    }
    let index = found.ok_or(KernelLoaderError::ModuleLookup(ModuleLookupError::NotFound))?;
    let selected = modules[index];
    if selected.start >= selected.end {
        return Err(KernelLoaderError::ModuleLookup(ModuleLookupError::InvalidRange));
    }
    for (other_index, other) in modules.iter().enumerate() {
        if other_index == index || other.start >= other.end {
            continue;
        }
        if selected.start < other.end && other.start < selected.end {
            return Err(KernelLoaderError::ModuleLookup(ModuleLookupError::OverlappingRange));
        }
    }
    Ok(selected)
}

/// Load a pre-resolved module. Module command-line identity/uniqueness is established by
/// find_named_user_module(); this function independently verifies the physical span and HHDM.
pub fn load_user_module(
    module: BootModule,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    sections: &KernelSectionLayout,
    audit_scratch: &mut AliasAuditScratch,
) -> Result<LoadedUserImage, KernelLoaderError> {
    if module.start >= module.end {
        return Err(KernelLoaderError::InvalidModuleRange);
    }
    if module.end > PHYS_MAP_MAX_PHYS || module.start >= PHYS_MAP_MAX_PHYS {
        return Err(KernelLoaderError::ModuleOutsideHhdm);
    }
    let len_u64 = module
        .end
        .checked_sub(module.start)
        .ok_or(KernelLoaderError::InvalidModuleRange)?;
    if len_u64 == 0 || len_u64 > isize::MAX as u64 {
        return Err(KernelLoaderError::InvalidModuleRange);
    }
    let len = usize::try_from(len_u64).map_err(|_| KernelLoaderError::InvalidModuleRange)?;
    let bytes = unsafe { mm::hhdm_slice(module.start, len) }
        .ok_or(KernelLoaderError::ModuleOutsideHhdm)?;
    load_user_elf_bytes(bytes, alloc, master_pml4_phys, sections, audit_scratch)
}

/// Build an image from already bounded ELF bytes. Exposed separately so the live harness can
/// prove truncated input is rejected before the allocator is touched.
pub fn load_user_elf_bytes(
    elf_bytes: &[u8],
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
    sections: &KernelSectionLayout,
    audit_scratch: &mut AliasAuditScratch,
) -> Result<LoadedUserImage, KernelLoaderError> {
    let _guard = mm::lock_user_vm();
    let active = mm::read_cr3() & PTE_ADDR_MASK;
    let master = master_pml4_phys & PTE_ADDR_MASK;
    if active != master {
        return Err(KernelLoaderError::Image(
            ElfLoadError::InvalidActiveAddressSpace,
        ));
    }
    let mut access = HhdmTableAccess;
    load_elf64_transactional(
        &mut access,
        alloc,
        master,
        active,
        elf_bytes,
        sections,
        audit_scratch,
        mm::invlpg,
    )
    .map_err(KernelLoaderError::Image)
}

/// Destroy a previously loaded user image after returning to the master CR3.
pub fn destroy_user_image(
    image: &LoadedUserImage,
    alloc: &mut PhysFrameAllocator,
    master_pml4_phys: u64,
) -> Result<(), KernelLoaderError> {
    let _guard = mm::lock_user_vm();
    let active = mm::read_cr3() & PTE_ADDR_MASK;
    let master = master_pml4_phys & PTE_ADDR_MASK;
    if active != master {
        return Err(KernelLoaderError::Destroy(PagingError::ActiveAddressSpace));
    }
    let mut access = HhdmTableAccess;
    destroy_loaded_user_image(
        &mut access,
        alloc,
        master,
        active,
        image,
        mm::invlpg,
    )
    .map_err(KernelLoaderError::Destroy)
}
