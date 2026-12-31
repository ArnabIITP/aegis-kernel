//! Capability-Table Data Structure (`CSpace`) with attenuation-only derivation and revocation.
//!
//! Pure `no_std` capability table and rights logic shared with M2-E syscalls (`SYS_CAP_DERIVE`,
//! `SYS_CAP_DROP`). `mint()` is kernel-private and never exposed as a Ring 3 syscall.

use aegis_abi::syscall::{
    decode_cap_handle, encode_cap_handle, RIGHTS_KNOWN_MASK, RIGHT_GRANT, RIGHT_READ, RIGHT_RECV,
    RIGHT_REVOKE, RIGHT_SEND, RIGHT_WRITE,
};

pub const MAX_CAPS_PER_SPACE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u16);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(RIGHT_READ);
    pub const WRITE: Self = Self(RIGHT_WRITE);
    pub const SEND: Self = Self(RIGHT_SEND);
    pub const RECV: Self = Self(RIGHT_RECV);
    pub const GRANT: Self = Self(RIGHT_GRANT);
    pub const REVOKE: Self = Self(RIGHT_REVOKE);
    pub const ALL: Self = Self(RIGHTS_KNOWN_MASK);

    /// Strictly decode an untrusted 64-bit Ring 3 rights mask; rejects any unknown bit.
    pub const fn from_u64_strict(raw: u64) -> Option<Self> {
        if (raw & !(RIGHTS_KNOWN_MASK as u64)) != 0 {
            return None;
        }
        Some(Self(raw as u16))
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn bits(self) -> u16 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Endpoint,
    MemoryRegion,
    DriverIrq,
    Console,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapHandle {
    pub slot: u16,
    pub generation: u32,
}

impl CapHandle {
    pub const fn to_abi_u64(self) -> u64 {
        encode_cap_handle(self.slot, self.generation)
    }

    pub const fn from_abi_u64(raw: u64) -> Option<Self> {
        match decode_cap_handle(raw) {
            Some((slot, generation)) => Some(Self { slot, generation }),
            None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub object_id: u32,
    pub kind: ObjectKind,
    pub rights: Rights,
    pub generation: u32,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapError {
    TableFull,
    InvalidOrRevoked,
    InsufficientRights,
    EscalationDenied,
    WrongObjectKind,
}

pub struct CSpace {
    slots: [Option<Capability>; MAX_CAPS_PER_SPACE],
    next_generation: u32,
}

impl Default for CSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl CSpace {
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_CAPS_PER_SPACE],
            next_generation: 1,
        }
    }

    /// Mint a root capability into this CSpace.
    /// In M2+, CSpaces live strictly in Ring 0 kernel memory and `mint` is never exposed as a syscall.
    pub fn mint(
        &mut self,
        object_id: u32,
        kind: ObjectKind,
        rights: Rights,
    ) -> Result<CapHandle, CapError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                let gen = self.next_generation;
                self.next_generation = self.next_generation.wrapping_add(1).max(1);
                *slot = Some(Capability {
                    object_id,
                    kind,
                    rights,
                    generation: gen,
                    active: true,
                });
                return Ok(CapHandle {
                    slot: idx as u16,
                    generation: gen,
                });
            }
        }
        Err(CapError::TableFull)
    }

    /// Validate that a caller's handle is authentic, active, of the right kind, and holds required rights.
    pub fn verify(
        &self,
        handle: CapHandle,
        expected_kind: ObjectKind,
        required: Rights,
    ) -> Result<Capability, CapError> {
        let idx = handle.slot as usize;
        if idx >= MAX_CAPS_PER_SPACE {
            return Err(CapError::InvalidOrRevoked);
        }
        let cap = match self.slots[idx] {
            Some(c) if c.active && c.generation == handle.generation => c,
            _ => return Err(CapError::InvalidOrRevoked),
        };
        if cap.kind != expected_kind {
            return Err(CapError::WrongObjectKind);
        }
        if !cap.rights.contains(required) {
            return Err(CapError::InsufficientRights);
        }
        Ok(cap)
    }

    /// Derive a new capability with equal or strictly fewer rights (attenuation-only).
    /// Requires `Rights::GRANT` on `source`. Requesting any right not present on `source`
    /// fails with `CapError::EscalationDenied`.
    pub fn derive(
        &mut self,
        source: CapHandle,
        requested_rights: Rights,
    ) -> Result<CapHandle, CapError> {
        let idx = source.slot as usize;
        if idx >= MAX_CAPS_PER_SPACE {
            return Err(CapError::InvalidOrRevoked);
        }
        let parent = match self.slots[idx] {
            Some(c) if c.active && c.generation == source.generation => c,
            _ => return Err(CapError::InvalidOrRevoked),
        };
        if !parent.rights.contains(Rights::GRANT) {
            return Err(CapError::InsufficientRights);
        }
        if !parent.rights.contains(requested_rights) {
            return Err(CapError::EscalationDenied);
        }
        self.mint(parent.object_id, parent.kind, requested_rights)
    }

    /// Self-removal (`SYS_CAP_DROP`) / local revocation: permanently invalidates the handle
    /// in this `CSpace` without requiring `Rights::REVOKE`.
    pub fn revoke(&mut self, handle: CapHandle) -> Result<(), CapError> {
        let idx = handle.slot as usize;
        if idx >= MAX_CAPS_PER_SPACE {
            return Err(CapError::InvalidOrRevoked);
        }
        match self.slots[idx] {
            Some(c) if c.active && c.generation == handle.generation => {
                self.slots[idx] = None;
                Ok(())
            }
            _ => Err(CapError::InvalidOrRevoked),
        }
    }

    /// Revoke all capabilities pointing to a given kernel object ID.
    pub fn revoke_object(&mut self, object_id: u32) -> usize {
        let mut revoked = 0;
        for slot in self.slots.iter_mut() {
            if let Some(c) = slot {
                if c.object_id == object_id {
                    *slot = None;
                    revoked += 1;
                }
            }
        }
        revoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_privilege_escalation_and_forgery() {
        let mut cs = CSpace::new();
        let ro_grant = cs
            .mint(42, ObjectKind::MemoryRegion, Rights::READ.union(Rights::GRANT))
            .unwrap();

        let ro_only = cs.derive(ro_grant, Rights::READ).unwrap();
        assert!(cs.verify(ro_only, ObjectKind::MemoryRegion, Rights::READ).is_ok());

        assert_eq!(
            cs.derive(ro_grant, Rights::READ.union(Rights::WRITE)),
            Err(CapError::EscalationDenied)
        );

        let forged = CapHandle {
            slot: ro_only.slot,
            generation: ro_only.generation + 999,
        };
        assert_eq!(
            cs.verify(forged, ObjectKind::MemoryRegion, Rights::READ),
            Err(CapError::InvalidOrRevoked)
        );

        cs.revoke(ro_only).unwrap();
        assert_eq!(
            cs.verify(ro_only, ObjectKind::MemoryRegion, Rights::READ),
            Err(CapError::InvalidOrRevoked)
        );
    }

    #[test]
    fn m2e01_strict_rights_decoding_grant_derivation_and_drop_lifecycle() {
        assert_eq!(Rights::from_u64_strict(0), Some(Rights::NONE));
        assert_eq!(
            Rights::from_u64_strict((RIGHT_SEND | RIGHT_GRANT) as u64),
            Some(Rights::SEND.union(Rights::GRANT))
        );
        // Any unknown right bit must be rejected.
        assert_eq!(Rights::from_u64_strict(1 << 6), None);
        assert_eq!(Rights::from_u64_strict(1 << 63), None);

        let mut cs = CSpace::new();
        let send_grant = cs
            .mint(100, ObjectKind::Endpoint, Rights::SEND.union(Rights::GRANT))
            .unwrap();
        let raw = send_grant.to_abi_u64();
        assert_eq!(CapHandle::from_abi_u64(raw), Some(send_grant));
        assert_eq!(CapHandle::from_abi_u64(raw | (1u64 << 48)), None);

        // Attenuation without GRANT succeeds; derived handle cannot derive further.
        let send_only = cs.derive(send_grant, Rights::SEND).unwrap();
        assert_eq!(
            cs.derive(send_only, Rights::SEND),
            Err(CapError::InsufficientRights)
        );
        // Escalation to RECV fails even when GRANT is held.
        assert_eq!(
            cs.derive(send_grant, Rights::SEND.union(Rights::RECV)),
            Err(CapError::EscalationDenied)
        );

        // Self-drop works without Rights::REVOKE; second drop fails.
        assert!(cs.revoke(send_only).is_ok());
        assert_eq!(cs.revoke(send_only), Err(CapError::InvalidOrRevoked));
        assert_eq!(
            cs.verify(send_only, ObjectKind::Endpoint, Rights::SEND),
            Err(CapError::InvalidOrRevoked)
        );
        // Dropping derived handle does not revoke its parent.
        assert!(cs
            .verify(send_grant, ObjectKind::Endpoint, Rights::SEND)
            .is_ok());

        // Filling all 32 slots returns TableFull (-ENOMEM).
        for _ in 0..(MAX_CAPS_PER_SPACE - 1) {
            cs.derive(send_grant, Rights::SEND).unwrap();
        }
        assert_eq!(cs.derive(send_grant, Rights::SEND), Err(CapError::TableFull));
    }
}
