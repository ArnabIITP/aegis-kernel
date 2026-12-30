//! Capability-Table Data Structure (`CSpace`) with attenuation-only derivation and revocation.
//!
//! Milestone M1 scope: pure `no_std` capability table and rights logic.
//! `mint()` is public to the kernel crate and unit tests; hardware-enforced Ring 0 / Ring 3
//! isolation preventing untrusted user processes from invoking `mint()` begins in Milestone M2.

pub const MAX_CAPS_PER_SPACE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u16);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const SEND: Self = Self(1 << 2);
    pub const RECV: Self = Self(1 << 3);
    pub const GRANT: Self = Self(1 << 4);
    pub const REVOKE: Self = Self(1 << 5);
    pub const ALL: Self = Self(0b11_1111);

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
    /// Attempting to request any right not present on the source handle fails with EscalationDenied.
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

    /// Revoke a specific capability handle (invalidates the handle permanently).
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
}
