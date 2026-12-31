//! Shared Ring 0 / Ring 3 Syscall ABI v0.2.2 (M2-E, M2_SPEC v0.2.2 Section 6).
//!
//! Register convention:
//! - `rax`: syscall ID on entry; signed return value (`>= 0` success, `< 0` `-Errno`) on exit.
//! - `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`: arguments 0..5.
//! - Unknown syscall IDs (`> MAX_SYSCALL_ID`) return `-EINVAL`.
//! - `SYS_IPC_SEND` returns `0` on success.

pub const SYS_EXIT: u64 = 0;
pub const SYS_YIELD: u64 = 1;
pub const SYS_CONSOLE_WRITE: u64 = 2;
pub const SYS_CAP_DERIVE: u64 = 3;
pub const SYS_CAP_DROP: u64 = 4;
pub const SYS_IPC_SEND: u64 = 5;
pub const SYS_IPC_RECV: u64 = 6;
pub const SYS_GET_PID: u64 = 7;
pub const MAX_SYSCALL_ID: u64 = SYS_GET_PID;

/// Maximum single IPC payload size in bytes (M2_SPEC v0.2.2 Section 6).
pub const IPC_MAX_MSG_BYTES: usize = 256;

/// Capability rights bitflags shared between Ring 3 ABI and `aegis-core::capability::Rights`.
pub const RIGHT_READ: u16 = 1 << 0;
pub const RIGHT_WRITE: u16 = 1 << 1;
pub const RIGHT_SEND: u16 = 1 << 2;
pub const RIGHT_RECV: u16 = 1 << 3;
pub const RIGHT_GRANT: u16 = 1 << 4;
pub const RIGHT_REVOKE: u16 = 1 << 5;
pub const RIGHTS_KNOWN_MASK: u16 =
    RIGHT_READ | RIGHT_WRITE | RIGHT_SEND | RIGHT_RECV | RIGHT_GRANT | RIGHT_REVOKE;

/// 48-bit canonical wire encoding for a capability handle:
/// - Bits `15:0`  = `slot` (`u16`)
/// - Bits `47:16` = `generation` (`u32`, must be non-zero)
/// - Bits `63:48` = `0` (guarantees every valid handle fits in non-negative `i64`)
pub const CAP_HANDLE_UPPER_MASK: u64 = 0xFFFF_0000_0000_0000;

pub const fn encode_cap_handle(slot: u16, generation: u32) -> u64 {
    ((generation as u64) << 16) | (slot as u64)
}

/// Strictly decode a 64-bit ABI capability handle.
/// Rejects any non-zero upper bits (`63..48`) or zero generation to prevent silent truncation.
pub const fn decode_cap_handle(raw: u64) -> Option<(u16, u32)> {
    if (raw & CAP_HANDLE_UPPER_MASK) != 0 {
        return None;
    }
    let generation = ((raw >> 16) & 0xFFFF_FFFF) as u32;
    if generation == 0 {
        return None;
    }
    let slot = (raw & 0xFFFF) as u16;
    Some((slot, generation))
}

/// Bootstrap capability handoff block placed on the M2-E user stack prior to `iretq`.
/// Contains strictly user-visible opaque handles and PID — zero Ring 0 addresses.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct M2eBootstrapCaps {
    pub console_cap: u64,
    pub ipc_send_grant_cap: u64,
    pub ipc_recv_cap: u64,
    pub expected_pid: u64,
}

impl M2eBootstrapCaps {
    pub const fn empty() -> Self {
        Self {
            console_cap: 0,
            ipc_send_grant_cap: 0,
            ipc_recv_cap: 0,
            expected_pid: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn m2e01_syscall_ids_rights_and_cap_handle_encoding() {
        assert_eq!(SYS_EXIT, 0);
        assert_eq!(SYS_YIELD, 1);
        assert_eq!(SYS_CONSOLE_WRITE, 2);
        assert_eq!(SYS_CAP_DERIVE, 3);
        assert_eq!(SYS_CAP_DROP, 4);
        assert_eq!(SYS_IPC_SEND, 5);
        assert_eq!(SYS_IPC_RECV, 6);
        assert_eq!(SYS_GET_PID, 7);
        assert_eq!(MAX_SYSCALL_ID, 7);
        assert_eq!(IPC_MAX_MSG_BYTES, 256);
        assert_eq!(RIGHTS_KNOWN_MASK, 0b11_1111);

        // Round-trip boundary capability handles; all encoded handles must be non-negative i64.
        for &(slot, generation) in &[(0u16, 1u32), (31, 42), (u16::MAX, u32::MAX)] {
            let encoded = encode_cap_handle(slot, generation);
            assert_eq!(encoded & CAP_HANDLE_UPPER_MASK, 0);
            assert!((encoded as i64) >= 0);
            assert_eq!(decode_cap_handle(encoded), Some((slot, generation)));
        }

        // Generation 0 is invalid.
        assert_eq!(decode_cap_handle(0), None);
        assert_eq!(decode_cap_handle(encode_cap_handle(5, 0)), None);

        // Non-zero upper bits (63..48) must never be silently truncated.
        let valid = encode_cap_handle(3, 7);
        assert_eq!(decode_cap_handle(valid | (1u64 << 48)), None);
        assert_eq!(decode_cap_handle(valid | (1u64 << 63)), None);
        assert_eq!(decode_cap_handle(u64::MAX), None);

        assert_eq!(size_of::<M2eBootstrapCaps>(), 32);
        assert_eq!(offset_of!(M2eBootstrapCaps, console_cap), 0);
        assert_eq!(offset_of!(M2eBootstrapCaps, ipc_send_grant_cap), 8);
        assert_eq!(offset_of!(M2eBootstrapCaps, ipc_recv_cap), 16);
        assert_eq!(offset_of!(M2eBootstrapCaps, expected_pid), 24);
    }
}
