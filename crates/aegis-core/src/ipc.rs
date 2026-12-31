//! Capability-Gated Bounded IPC Endpoint Router (M1 + M2-E 256-Byte Non-Truncating Upgrade).
//!
//! No task can send or receive messages without presenting a valid capability handle.
//! M2-E guarantees:
//! - Payloads up to `MAX_MSG_BYTES = 256` (`aegis_abi::syscall::IPC_MAX_MSG_BYTES`).
//! - `send_with`: copies payload *before* enqueuing so a copy fault (`-EFAULT`) never mutates queue state.
//! - `recv_with`: peeks head; if `msg.len > max_len` returns `BufferTooSmall` (`-EMSGSIZE`)
//!   without popping or truncating; copies *before* popping so `-EFAULT` preserves the queued message.
//! - Note: `IpcRouter` is ~35 KiB and MUST live in static `.bss` storage in bare-metal kernel code,
//!   never on a 16 KiB kernel stack.

use crate::capability::{CSpace, CapError, CapHandle, ObjectKind, Rights};
use aegis_abi::syscall::IPC_MAX_MSG_BYTES;

pub const MAX_ENDPOINTS: usize = 16;
pub const ENDPOINT_QUEUE_LEN: usize = 8;
pub const MAX_MSG_BYTES: usize = IPC_MAX_MSG_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcMessage {
    pub sender_tid: u16,
    pub len: usize,
    pub payload: [u8; MAX_MSG_BYTES],
}

impl IpcMessage {
    pub fn from_bytes(sender_tid: u16, data: &[u8]) -> Result<Self, IpcError> {
        if data.len() > MAX_MSG_BYTES {
            return Err(IpcError::MessageTooLarge);
        }
        let mut payload = [0u8; MAX_MSG_BYTES];
        payload[..data.len()].copy_from_slice(data);
        Ok(Self {
            sender_tid,
            len: data.len(),
            payload,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.payload[..self.len]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    AccessDenied(CapError),
    EndpointNotFound,
    QueueFull,
    QueueEmpty,
    MessageTooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcSendError<E> {
    Ipc(IpcError),
    Copy(E),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcRecvError<E> {
    Ipc(IpcError),
    BufferTooSmall { msg_len: usize, max_len: usize },
    Copy(E),
}

struct EndpointQueue {
    id: u32,
    active: bool,
    head: usize,
    tail: usize,
    count: usize,
    buf: [Option<IpcMessage>; ENDPOINT_QUEUE_LEN],
}

impl EndpointQueue {
    const fn empty() -> Self {
        Self {
            id: 0,
            active: false,
            head: 0,
            tail: 0,
            count: 0,
            buf: [None; ENDPOINT_QUEUE_LEN],
        }
    }
}

pub struct IpcRouter {
    endpoints: [EndpointQueue; MAX_ENDPOINTS],
    next_id: u32,
}

impl Default for IpcRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcRouter {
    pub const fn new() -> Self {
        Self {
            endpoints: [const { EndpointQueue::empty() }; MAX_ENDPOINTS],
            next_id: 100,
        }
    }

    pub fn create_endpoint(&mut self) -> Result<u32, IpcError> {
        for ep in self.endpoints.iter_mut() {
            if !ep.active {
                let id = self.next_id;
                self.next_id += 1;
                ep.id = id;
                ep.active = true;
                ep.head = 0;
                ep.tail = 0;
                ep.count = 0;
                ep.buf = [None; ENDPOINT_QUEUE_LEN];
                return Ok(id);
            }
        }
        Err(IpcError::QueueFull)
    }

    /// Return the current queued message count for an active endpoint (for tests/diagnostics).
    pub fn queued_count(&self, endpoint_id: u32) -> Option<usize> {
        self.endpoints
            .iter()
            .find(|e| e.active && e.id == endpoint_id)
            .map(|e| e.count)
    }

    pub fn send(
        &mut self,
        sender_cspace: &CSpace,
        handle: CapHandle,
        sender_tid: u16,
        data: &[u8],
    ) -> Result<(), IpcError> {
        match self.send_with(sender_cspace, handle, sender_tid, data.len(), |dst| {
            dst.copy_from_slice(data);
            Ok::<(), ()>(())
        }) {
            Ok(()) => Ok(()),
            Err(IpcSendError::Ipc(e)) => Err(e),
            Err(IpcSendError::Copy(())) => Err(IpcError::MessageTooLarge),
        }
    }

    /// Fault-safe M2-E send: validates capability, length (`<= 256`), endpoint existence, and
    /// queue space, then invokes `copy_in` into a staging message *before* mutating queue state.
    pub fn send_with<E, F>(
        &mut self,
        sender_cspace: &CSpace,
        handle: CapHandle,
        sender_tid: u16,
        len: usize,
        copy_in: F,
    ) -> Result<(), IpcSendError<E>>
    where
        F: FnOnce(&mut [u8]) -> Result<(), E>,
    {
        let cap = sender_cspace
            .verify(handle, ObjectKind::Endpoint, Rights::SEND)
            .map_err(|e| IpcSendError::Ipc(IpcError::AccessDenied(e)))?;
        if len > MAX_MSG_BYTES {
            return Err(IpcSendError::Ipc(IpcError::MessageTooLarge));
        }
        let ep_idx = self
            .endpoints
            .iter()
            .position(|e| e.active && e.id == cap.object_id)
            .ok_or(IpcSendError::Ipc(IpcError::EndpointNotFound))?;
        if self.endpoints[ep_idx].count >= ENDPOINT_QUEUE_LEN {
            return Err(IpcSendError::Ipc(IpcError::QueueFull));
        }

        let mut msg = IpcMessage {
            sender_tid,
            len,
            payload: [0u8; MAX_MSG_BYTES],
        };
        copy_in(&mut msg.payload[..len]).map_err(IpcSendError::Copy)?;

        let ep = &mut self.endpoints[ep_idx];
        ep.buf[ep.tail] = Some(msg);
        ep.tail = (ep.tail + 1) % ENDPOINT_QUEUE_LEN;
        ep.count += 1;
        Ok(())
    }

    /// Peek the head message without popping (requires `ObjectKind::Endpoint` + `Rights::RECV`).
    pub fn peek_head(
        &self,
        receiver_cspace: &CSpace,
        handle: CapHandle,
    ) -> Result<&IpcMessage, IpcError> {
        let cap = receiver_cspace
            .verify(handle, ObjectKind::Endpoint, Rights::RECV)
            .map_err(IpcError::AccessDenied)?;
        let ep = self
            .endpoints
            .iter()
            .find(|e| e.active && e.id == cap.object_id)
            .ok_or(IpcError::EndpointNotFound)?;
        if ep.count == 0 {
            return Err(IpcError::QueueEmpty);
        }
        ep.buf[ep.head].as_ref().ok_or(IpcError::QueueEmpty)
    }

    /// Non-truncating, fault-preserving M2-E receive:
    /// 1. Validates capability (`Endpoint` + `Rights::RECV`).
    /// 2. Returns `QueueEmpty` (`-EAGAIN`) if empty.
    /// 3. Peeks head: if `msg.len > max_len`, returns `BufferTooSmall` (`-EMSGSIZE`) without popping.
    /// 4. Calls `copy_out(msg.as_bytes())` *before* popping; on error, preserves head intact.
    /// 5. Pops head and returns exact `msg.len`.
    pub fn recv_with<E, F>(
        &mut self,
        receiver_cspace: &CSpace,
        handle: CapHandle,
        max_len: usize,
        copy_out: F,
    ) -> Result<usize, IpcRecvError<E>>
    where
        F: FnOnce(&[u8]) -> Result<(), E>,
    {
        let cap = receiver_cspace
            .verify(handle, ObjectKind::Endpoint, Rights::RECV)
            .map_err(|e| IpcRecvError::Ipc(IpcError::AccessDenied(e)))?;
        let ep_idx = self
            .endpoints
            .iter()
            .position(|e| e.active && e.id == cap.object_id)
            .ok_or(IpcRecvError::Ipc(IpcError::EndpointNotFound))?;
        if self.endpoints[ep_idx].count == 0 {
            return Err(IpcRecvError::Ipc(IpcError::QueueEmpty));
        }

        let head_idx = self.endpoints[ep_idx].head;
        let msg_len = {
            let msg = self.endpoints[ep_idx].buf[head_idx]
                .as_ref()
                .ok_or(IpcRecvError::Ipc(IpcError::QueueEmpty))?;
            if msg.len > max_len {
                return Err(IpcRecvError::BufferTooSmall {
                    msg_len: msg.len,
                    max_len,
                });
            }
            copy_out(msg.as_bytes()).map_err(IpcRecvError::Copy)?;
            msg.len
        };

        let ep = &mut self.endpoints[ep_idx];
        ep.buf[head_idx] = None;
        ep.head = (ep.head + 1) % ENDPOINT_QUEUE_LEN;
        ep.count -= 1;
        Ok(msg_len)
    }

    pub fn recv(
        &mut self,
        receiver_cspace: &CSpace,
        handle: CapHandle,
    ) -> Result<IpcMessage, IpcError> {
        let cap = receiver_cspace
            .verify(handle, ObjectKind::Endpoint, Rights::RECV)
            .map_err(IpcError::AccessDenied)?;
        let ep = self
            .endpoints
            .iter_mut()
            .find(|e| e.active && e.id == cap.object_id)
            .ok_or(IpcError::EndpointNotFound)?;
        if ep.count == 0 {
            return Err(IpcError::QueueEmpty);
        }
        let msg = ep.buf[ep.head].take().ok_or(IpcError::QueueEmpty)?;
        ep.head = (ep.head + 1) % ENDPOINT_QUEUE_LEN;
        ep.count -= 1;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_send_recv_capabilities_and_blocks_revoked() {
        let mut router = IpcRouter::new();
        let ep_id = router.create_endpoint().unwrap();

        let mut sender_cs = CSpace::new();
        let mut receiver_cs = CSpace::new();
        let send_cap = sender_cs
            .mint(ep_id, ObjectKind::Endpoint, Rights::SEND)
            .unwrap();
        let recv_cap = receiver_cs
            .mint(ep_id, ObjectKind::Endpoint, Rights::RECV)
            .unwrap();

        router.send(&sender_cs, send_cap, 3, b"ping-vfs").unwrap();
        let msg = router.recv(&receiver_cs, recv_cap).unwrap();
        assert_eq!(msg.sender_tid, 3);
        assert_eq!(msg.as_bytes(), b"ping-vfs");

        assert_eq!(
            router.send(&receiver_cs, recv_cap, 2, b"illegal"),
            Err(IpcError::AccessDenied(CapError::InsufficientRights))
        );

        sender_cs.revoke(send_cap).unwrap();
        assert_eq!(
            router.send(&sender_cs, send_cap, 3, b"after-revoke"),
            Err(IpcError::AccessDenied(CapError::InvalidOrRevoked))
        );
    }

    #[test]
    fn m2e01_ipc_256b_non_truncating_and_fault_preserving() {
        let mut router = IpcRouter::new();
        let ep_id = router.create_endpoint().unwrap();
        let mut cs = CSpace::new();
        let send_cap = cs.mint(ep_id, ObjectKind::Endpoint, Rights::SEND).unwrap();
        let recv_cap = cs.mint(ep_id, ObjectKind::Endpoint, Rights::RECV).unwrap();

        // Empty queue returns QueueEmpty (-EAGAIN).
        assert_eq!(
            router.recv_with(&cs, recv_cap, 256, |_| Ok::<(), i64>(())),
            Err(IpcRecvError::Ipc(IpcError::QueueEmpty))
        );

        // 257-byte payload rejected with MessageTooLarge (-EINVAL) without invoking copy_in.
        let mut copy_called = false;
        assert_eq!(
            router.send_with(&cs, send_cap, 1, MAX_MSG_BYTES + 1, |_| {
                copy_called = true;
                Ok::<(), i64>(())
            }),
            Err(IpcSendError::Ipc(IpcError::MessageTooLarge))
        );
        assert!(!copy_called);
        assert_eq!(router.queued_count(ep_id), Some(0));

        // Faulting copy_in (-EFAULT) leaves queue untouched.
        assert_eq!(
            router.send_with(&cs, send_cap, 1, 64, |_| Err::<(), i64>(-14)),
            Err(IpcSendError::Copy(-14))
        );
        assert_eq!(router.queued_count(ep_id), Some(0));

        // Exact 256-byte payload succeeds (exceeds legacy 64-byte M1 ceiling).
        let mut payload = [0u8; MAX_MSG_BYTES];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3).wrapping_add(7);
        }
        router
            .send_with(&cs, send_cap, 9, payload.len(), |dst| {
                dst.copy_from_slice(&payload);
                Ok::<(), i64>(())
            })
            .unwrap();
        assert_eq!(router.queued_count(ep_id), Some(1));

        // Short receive buffer returns BufferTooSmall (-EMSGSIZE) WITHOUT popping or truncating.
        let mut short_copy_called = false;
        assert_eq!(
            router.recv_with(&cs, recv_cap, 100, |_| {
                short_copy_called = true;
                Ok::<(), i64>(())
            }),
            Err(IpcRecvError::BufferTooSmall {
                msg_len: 256,
                max_len: 100
            })
        );
        assert!(!short_copy_called);
        assert_eq!(router.queued_count(ep_id), Some(1));
        assert_eq!(router.peek_head(&cs, recv_cap).unwrap().as_bytes(), &payload);

        // Faulting copy_out (-EFAULT, e.g. RO destination) preserves head message intact.
        assert_eq!(
            router.recv_with(&cs, recv_cap, 256, |_| Err::<(), i64>(-14)),
            Err(IpcRecvError::Copy(-14))
        );
        assert_eq!(router.queued_count(ep_id), Some(1));

        // Retry with full writable buffer succeeds and pops exact 256 bytes.
        let mut out = [0u8; MAX_MSG_BYTES];
        let copied = router
            .recv_with(&cs, recv_cap, out.len(), |src| {
                out[..src.len()].copy_from_slice(src);
                Ok::<(), i64>(())
            })
            .unwrap();
        assert_eq!(copied, 256);
        assert_eq!(out, payload);
        assert_eq!(router.queued_count(ep_id), Some(0));

        // Filling queue to ENDPOINT_QUEUE_LEN triggers QueueFull (-EAGAIN) on next send.
        for i in 0..ENDPOINT_QUEUE_LEN {
            router.send(&cs, send_cap, 1, &[i as u8; 4]).unwrap();
        }
        assert_eq!(
            router.send(&cs, send_cap, 1, b"overflow"),
            Err(IpcError::QueueFull)
        );
    }
}
