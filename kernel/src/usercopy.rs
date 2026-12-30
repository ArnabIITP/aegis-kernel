//! M2-C fault-safe user-memory copy API.
//! Software validation is the first layer; the assembly implementation provides the SMAP
//! hardware boundary and a #PF fixup for faults that still occur after validation.

use crate::mm::UserAddressSpace;
use aegis_abi::errno::Errno;
use aegis_core::paging::UserBufferError;

extern "C" {
    fn __aegis_user_copy(dst: *mut u8, src: *const u8, len: usize) -> i64;
    fn aegis_m2c_smap_probe(user_addr: u64) -> u64;
}

fn map_validation_error(error: UserBufferError) -> Errno {
    match error {
        UserBufferError::TooLarge => Errno::EINVAL,
        UserBufferError::AddressOverflow
        | UserBufferError::OutsideUserRange
        | UserBufferError::Unmapped
        | UserBufferError::NotUserAccessible
        | UserBufferError::ReadOnlyDestination
        | UserBufferError::UnsupportedHugePage => Errno::EFAULT,
    }
}

/// Copy bytes from a user virtual address into a trusted kernel slice.
/// Returns EINVAL for lengths above 4 KiB and EFAULT for invalid user mappings.
pub fn copy_from_user(
    space: &UserAddressSpace,
    dst: &mut [u8],
    user_src: u64,
) -> Result<(), Errno> {
    let _guard = crate::mm::lock_user_vm();
    space
        .validate_buffer_locked(user_src, dst.len(), false)
        .map_err(map_validation_error)?;
    let result = unsafe { __aegis_user_copy(dst.as_mut_ptr(), user_src as *const u8, dst.len()) };
    if result == 0 {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// Copy bytes from a trusted kernel slice into a writable user virtual address.
pub fn copy_to_user(
    space: &UserAddressSpace,
    user_dst: u64,
    src: &[u8],
) -> Result<(), Errno> {
    let _guard = crate::mm::lock_user_vm();
    space
        .validate_buffer_locked(user_dst, src.len(), true)
        .map_err(map_validation_error)?;
    let result = unsafe { __aegis_user_copy(user_dst as *mut u8, src.as_ptr(), src.len()) };
    if result == 0 {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// Direct hardware SMAP enforcement probe. The caller must have the supplied page mapped as
/// USER=1 in the active PML4. This intentionally bypasses STAC and is used only by M2-C tests.
pub fn smap_direct_read_probe(user_addr: u64) -> u64 {
    let _guard = crate::mm::lock_user_vm();
    crate::idt::arm_m2c_smap_probe(user_addr);
    let result = unsafe { aegis_m2c_smap_probe(user_addr) };
    crate::idt::disarm_m2c_smap_probe();
    result
}

/// Bypass Layer-1 software validation and deliberately invoke the raw assembly path.
/// Unsafe because invalid pointers can fault; M2-C uses this only to test the assembly #PF fixup.
pub unsafe fn raw_copy_for_fault_test(dst: *mut u8, src: *const u8, len: usize) -> i64 {
    let _guard = crate::mm::lock_user_vm();
    __aegis_user_copy(dst, src, len)
}
